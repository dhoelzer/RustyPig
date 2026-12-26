// rna_fingerprint_ua_parity_test.rs — rna_fingerprint_ua twin (C53 data
// face + the U9g MPSE/match legs over the U9e SearchTool).
// Ground: network_inspectors/rna/rna_fingerprint_ua.h  89 L /
//         md5 0482ec1228182422d5dd972a4482c869
//         network_inspectors/rna/rna_fingerprint_ua.cc 215 L /
//         md5 66d040e72b0fec2e23505b86379cc82b
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default. The seat test's single `unsafe` deref
// rides the C48/C49/C52 seat-test precedent (SAFETY-commented, borrowed
// local alive for the whole body); the U9g MPSE tests add SAFETY-
// commented `unsafe` blocks for the direct match_ua_part callback call
// (the deviceinfo collect_rows twin precedent,
// rna_fingerprint_deviceinfo_parity_test.rs:743-769); `unsafe` is NOT in
// the token-scan set and the task scopes "No unsafe" to the LANDED faces
// (src), not the twin.
//
// NO WARNING CAPTURE: the ground rna_fingerprint_ua.cc carries ZERO
// WarningMessage legs (measured 0 grep hits), so this twin registers NO
// warning sink (unlike the C48/C52 twins).
//
// U9g MPSE ENGINE BOOTSTRAP: the make_mpse/match_mpse tests ride the
// search_tool_parity_test.rs:236-251 `ensure_engine` precedent
// (PluginManager::init + load_plugins(se_ac_full) + acf_init — the
// acsmx2_init_xlatcase precondition); the counters ride per-test locals
// (NEVER shared statics, the --no-fail-fast parallel law).

use std::fs;
use std::path::Path;

use snort3::managers::plugin_manager::PluginManager;
use snort3::search_engines::ac_full::{acf_init, se_ac_full};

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
// (h) has_pattern: the REAL seat check (h:51-52 — `return os_mpse !=
//     nullptr;`). U9g landed the make_mpse leg, so the predicate is the
//     live seat state: false on a default processor (os_mpse null), true
//     after make_mpse builds the seat (the U9f deviceinfo fold).
// ---------------------------------------------------------------------------
#[test]
fn ua_has_pattern_real_seat_check() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::UaFpProcessor;

    // Default processor: os_mpse is null -> has_pattern false (h:51-52,
    // the ground `os_mpse != nullptr` reads is_some()).
    let proc = UaFpProcessor::default();
    assert!(
        !proc.has_pattern(),
        "has_pattern false while os_mpse null (h:51-52)"
    );
}

// ---------------------------------------------------------------------------
// (i) U9g MPSE/match legs (cc:104-215). The engine bootstrap rides the
//     search_tool_parity_test.rs:236-251 `ensure_engine` precedent; the
//     fixtures ride per-test locals (NEVER shared statics).
// ---------------------------------------------------------------------------

/// Bootstrap the ac_full engine seat (the search_tool_parity_test.rs:236-251
/// `ensure_engine` precedent). SAFETY: PluginManager::init/load_plugins and
/// acf_init are the house `unsafe extern "C"` engine-registration legs
/// (ac_full.rs:477-482, plugin_manager.rs:300/:311); acf_init is idempotent
/// (ac_full.rs:475-476), PluginManager::init + load_plugins are idempotent
/// (plugin_manager.rs:944-954 `entry().or_insert_with`).
fn ensure_ua_engine() {
    unsafe {
        PluginManager::init();
        PluginManager::load_plugins(se_ac_full());
        acf_init();
    }
}

/// cc:149-158 `match_ua_part` direct-call test: the callback casts `id`
/// back to `UaFingerprint*`, dedups via the cc:46-49 operator== (the
/// 3-field quirk), pushes the pointer, returns 0. The deviceinfo
/// collect_rows twin precedent (rna_fingerprint_deviceinfo_parity_test.rs
/// :743-769).
#[test]
fn ua_match_ua_part_direct_call() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{
        match_ua_part, UaFingerprint,
    };

    // Per-test locals (NEVER shared statics).
    let fp1 = UaFingerprint { fpid: 10, part_num: 0, total_parts: 2, ..Default::default() };
    let fp2 = UaFingerprint { fpid: 20, part_num: 0, total_parts: 1, ..Default::default() };

    let mut matched: Vec<*const UaFingerprint> = Vec::new();
    let id1 = &fp1 as *const UaFingerprint as *mut std::ffi::c_void;
    let data = &mut matched as *mut Vec<*const UaFingerprint> as *mut std::ffi::c_void;

    // SAFETY: id1 points at the live `fp1` (this scope); data points at the
    // live `matched` (this scope). The callback casts back and pushes
    // &fp1; both allocations outlive the call.
    let rc = unsafe { match_ua_part(id1, std::ptr::null_mut(), 0, data, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "cc:157 match_ua_part returns 0 (keep walking)");
    assert_eq!(matched.len(), 1, "cc:156 one pointer pushed");
    assert_eq!(
        matched[0],
        std::ptr::from_ref(&fp1),
        "the pushed pointer is the fp1 address (1-to-1 fold)"
    );

    // cc:154-155 DEDUP: a second call with the SAME operator== identity
    // (fpid=10, part_num=0, total_parts=2) does NOT push (the 3-field
    // quirk: user_agent is NEVER compared, cc:46-49).
    let fp1_dup = UaFingerprint { fpid: 10, part_num: 0, total_parts: 2, user_agent: "different".to_string(), ..Default::default() };
    let id_dup = &fp1_dup as *const UaFingerprint as *mut std::ffi::c_void;
    // SAFETY: same as above (live locals).
    let rc2 = unsafe { match_ua_part(id_dup, std::ptr::null_mut(), 0, data, std::ptr::null_mut()) };
    assert_eq!(rc2, 0, "cc:157 dedup path also returns 0");
    assert_eq!(matched.len(), 1, "cc:154-155 dedup: no second push (3-field quirk)");

    // A DIFFERENT fpid -> NOT deduped -> pushed.
    let id2 = &fp2 as *const UaFingerprint as *mut std::ffi::c_void;
    // SAFETY: same as above (live locals).
    let rc3 = unsafe { match_ua_part(id2, std::ptr::null_mut(), 0, data, std::ptr::null_mut()) };
    assert_eq!(rc3, 0, "cc:157 different-fpid path also returns 0");
    assert_eq!(matched.len(), 2, "cc:156 different fpid -> pushed (no dedup)");

    // TRUE 3-Field-quirk dedup: the ground operator== (cc:46-49) compares
    // ONLY (fpid, part_num, total_parts) — user_agent is NEVER compared.
    // Two fps with identical triples but different user_agent dedup.
    let fp_ua_a = UaFingerprint { fpid: 7, part_num: 0, total_parts: 1, user_agent: "Alpha".to_string(), ..Default::default() };
    let fp_ua_b = UaFingerprint { fpid: 7, part_num: 0, total_parts: 1, user_agent: "Beta".to_string(), ..Default::default() };
    let mut matched2: Vec<*const UaFingerprint> = Vec::new();
    let data2 = &mut matched2 as *mut Vec<*const UaFingerprint> as *mut std::ffi::c_void;
    // SAFETY: both fps are live locals; data2 points at the live matched2.
    let rca = unsafe { match_ua_part(&fp_ua_a as *const UaFingerprint as *mut std::ffi::c_void, std::ptr::null_mut(), 0, data2, std::ptr::null_mut()) };
    assert_eq!(rca, 0, "cc:157 quirk-a path returns 0");
    let rcb = unsafe { match_ua_part(&fp_ua_b as *const UaFingerprint as *mut std::ffi::c_void, std::ptr::null_mut(), 0, data2, std::ptr::null_mut()) };
    assert_eq!(rcb, 0, "cc:157 quirk-b path returns 0");
    assert_eq!(matched2.len(), 1, "cc:46-49 3-field quirk: same (fpid,part_num,total_parts) -> deduped even with different user_agent");
}

/// cc:160-166 `CompareParts` direct-call test: the `(fpid, part_num)`
/// sort key. The ground struct folds to a free fn; the key is the
/// lexicographic `(fpid, part_num)` order.
#[test]
fn ua_compare_parts_sort_key() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{compare_parts, UaFingerprint};

    let a = UaFingerprint { fpid: 1, part_num: 0, ..Default::default() };
    let b = UaFingerprint { fpid: 2, part_num: 0, ..Default::default() };
    let c = UaFingerprint { fpid: 1, part_num: 1, ..Default::default() };

    // cc:164: (p1->fpid < p2->fpid) or (p1->fpid == p2->fpid and
    //   p1->part_num < p2->part_num);
    assert!(compare_parts(&a, &b), "fpid 1 < 2 -> Less");
    assert!(!compare_parts(&b, &a), "fpid 2 > 1 -> not Less");
    assert!(compare_parts(&a, &c), "same fpid, part_num 0 < 1 -> Less");
    assert!(!compare_parts(&c, &a), "same fpid, part_num 1 > 0 -> not Less");
    assert!(!compare_parts(&a, &a), "same (fpid, part_num) -> not Less");
}

/// cc:168-198 `search_ua_fp` direct-call test: the find_all + sort +
/// part_num walk. The ground `static inline` folds to a free fn; the
/// out-vector is `Vec<*const UaFingerprint>` (the U9f collect_rows fold),
/// the return is an owned `Option<UaFingerprint>` CLONE (the out-param
/// fold cite, host_tracker.rs:1833-:1848).
#[test]
fn ua_search_ua_fp_walk() {
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{search_ua_fp, UaFingerprint, UaFpProcessor};
    use snort3::search_engines::search_tool::SearchTool;

    ensure_ua_engine();

    // cc:170-171: if ( !mpse ) return nullptr;
    assert!(search_ua_fp(None, "test", 4).is_none(), "cc:170-171 null seat -> None");

    // The REAL walk (the total_parts fixture note, cc:71/cc:83/cc:192):
    // two fps share fpid=5; part 0 and part 1 both match; the walk picks
    // the LONGEST user_agent among the complete-part fps (cc:192-194).
    let fp_short = UaFingerprint { fpid: 5, part_num: 0, total_parts: 2, user_agent: "abc".to_string(), ..Default::default() };
    let fp_long = UaFingerprint { fpid: 5, part_num: 1, total_parts: 2, user_agent: "abcdef".to_string(), ..Default::default() };
    let fps = [fp_short, fp_long];

    let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);
    for fp in &fps {
        let id = fp as *const UaFingerprint as *mut std::ffi::c_void;
        // SAFETY: `st` is a live local; `fp` outlives the search; the id
        // fold is the make_mpse id-fold precedent (search_tool.rs:246-251).
        st.add(fp.user_agent.as_ptr(), fp.user_agent.len() as u32, id, true, true);
    }
    st.prep();
    // The text "abcdef" contains BOTH patterns ("abc" and "abcdef"), so
    // the engine reports both parts (the walk needs all total_parts).
    let result = search_ua_fp(Some(&mut st), "abcdef", 6);
    assert!(result.is_some(), "real walk: both parts match -> Some");
    let result = result.unwrap_or_default(); // SAFETY: checked is_some above.
    assert_eq!(result.fpid, 5, "fpid 5");
    assert_eq!(result.user_agent.len(), 6, "cc:193 longest user_agent wins");
}

/// cc:200-215 `match_mpse` end-to-end test: push UaFingerprints into
/// os_fps, make_mpse(true), match_mpse on a matching UA returns the osfp;
/// non-matching returns null. The out-params fold to the owned tuple
/// `(Option<UaFingerprint>, Option<String>, bool)` (the U3/U4 precedent,
/// host_tracker.rs:1833-:1848).
#[test]
fn ua_match_mpse_end_to_end() {
    ensure_ua_engine();
    use snort3::network_inspectors::rna::rna_fingerprint_ua::{UaFingerprint, UaFpProcessor};

    let mut proc = UaFpProcessor::default();
    // GROUND FIXTURE NOTE: the ground push paths set `total_parts = 1`
    // (cc:71) or `= user_agent.size()` (cc:83); the part-walk
    // (cc:192 `++part_num == fp->total_parts`) can never match a
    // `total_parts = 0` fixture (1 == 0 is false), so the realistic
    // `total_parts: 1` is required for a live seat.
    proc.push_agent(UaFingerprint {
        fpid: 100,
        part_num: 0,
        total_parts: 1,
        user_agent: "Chrome/91".to_string(),
        ..Default::default()
    });
    proc.push_agent(UaFingerprint {
        fpid: 101,
        part_num: 0,
        total_parts: 1,
        user_agent: "Safari/605".to_string(),
        ..Default::default()
    });

    // cc:104-147: make_mpse(true) — priority deletes the null seat, then
    // the `!seat and !fps.empty()` guard passes (os_fps non-empty) ->
    // os_mpse built.
    proc.make_mpse(true);
    assert!(proc.has_pattern(), "h:51-52 has_pattern true after make_mpse");

    // cc:200-215: match_mpse on a MATCHING UA ("Chrome/91" substring) ->
    // the osfp is Some(Chrome/91). Signature fold: (host, uagent) -> the
    // ground (host, uagent) char* pair; the out-params ride the tuple.
    let (osfp, _device_info, _jb) = proc.match_mpse("", "Chrome/91.0.4472.77");
    assert!(osfp.is_some(), "cc:204 matching UA -> osfp Some");
    let osfp = osfp.unwrap_or_default(); // SAFETY: checked is_some above.
    assert_eq!(osfp.fpid, 100, "cc:204 osfp.fpid 100 (Chrome/91)");

    // A NON-MATCHING UA -> osfp None.
    let (no_osfp, _dev, _jb) = proc.match_mpse("", "Firefox/89");
    assert!(no_osfp.is_none(), "cc:204-206 non-matching UA -> osfp None");
}