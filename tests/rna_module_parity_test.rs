// rna_module_parity_test.rs — C51 twin: the rna_module dependency-free
// core (is_valid_fqn cc:776-782, set() module-config legs cc:534-546,
// begin()/end() gates cc:476-482/cc:645-668).
// Ground: network_inspectors/rna/rna_module.cc — 849 L /
// md5 21227c2d2faa833f65ab9b64f5f2ac54 (re-measured 2026-12-25).
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert! and the ground reads
// ride unwrap_or_default.
//
// WARNING CAPTURE: the C48 bridge (framework/reload_survivor_subscriptions.rs
// :803 warning_message, first-registration-wins OnceLock sink) is captured
// via set_warning_sink in EXACTLY ONE test (stat_and_runflag_warnings) —
// the C50 precedent (rna_inspector_load_rna_conf_parity_test.rs:12-19).
// Both warning-emitting legs (the cc:540 stat warning + the cc:659
// ip_frags_only warning) are folded INTO that one test as deterministic
// sequential phases (same thread, same sink); every sibling test emits no
// warnings, so no sibling can lock DefaultWarnSink first and starve the
// capture.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::reload_survivor_subscriptions::{set_warning_sink, WarningSink};
use snort3::framework::value::Value;
use snort3::main::snort_configp::{RUN_FLAG__IP_FRAGS_ONLY, SnortConfig};
use snort3::network_inspectors::rna::rna_module::{is_valid_fqn, RnaModule};

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/rna_name_parity_test.rs with the expect() legs folded to
// unwrap_or_default per the token-scan law)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn _read(p: &Path) -> Vec<u8> {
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/rna", ground_base())).as_str()
}

// ---------------------------------------------------------------------------
// (f) ground identity pin — rna_module.cc md5 + line count
// ---------------------------------------------------------------------------
#[test]
fn ground_source_identity() {
    let path = format!("{}/rna_module.cc", GROUND_DIR());
    let content = _read(Path::new(&path));
    assert_eq!(
        md5_hex(&content),
        "21227c2d2faa833f65ab9b64f5f2ac54",
        "ground rna_module.cc MD5"
    );
    let text = String::from_utf8_lossy(&content);
    assert_eq!(text.lines().count(), 849, "ground rna_module.cc line count");
}

// ---------------------------------------------------------------------------
// (a) is_valid_fqn — the cc:776-782 7-way chain: all 7 valid fqns true,
// everything else false
// ---------------------------------------------------------------------------
#[test]
fn is_valid_fqn_seven_way_chain() {
    // the 7 valid fqns (cc:778-781; RNA_NAME = "rna", rna_name.h:24)
    let valid = [
        "rna",
        "rna.tcp_fingerprints",
        "rna.ua_fingerprints",
        "rna.ua_fingerprints.user_agent",
        "rna.udp_fingerprints",
        "rna.smb_fingerprints",
        "rna.deviceinfo_fingerprints",
    ];
    for fqn in valid {
        assert!(is_valid_fqn(fqn), "valid fqn accepted: {fqn}");
        // the h:126 static-face fold rides the same chain
        assert!(RnaModule::valid_fqn(fqn), "static face accepts: {fqn}");
    }
    // invalid fqns: near-misses + the deferred user_agent sub-key under
    // non-user_agent parents + empties
    let invalid = [
        "",
        "RNA",
        "rnA",
        "rna ",
        " rna",
        "rna.foo",
        "rna.tcp_fingerprints.user_agent", // the sub-key exists ONLY under ua (cc:779)
        "rna.udp_fingerprints.user_agent",
        "rna2",
        "xrna",
        "rnax",
    ];
    for fqn in invalid {
        assert!(!is_valid_fqn(fqn), "invalid fqn rejected: {fqn:?}");
        assert!(!RnaModule::valid_fqn(fqn), "static face rejects: {fqn:?}");
    }
}

// ---------------------------------------------------------------------------
// (d) begin() gate — invalid fqn -> false + NO mod_conf seat; valid fqn
// -> true + the cc:481-482 mod_conf seat initialized
// ---------------------------------------------------------------------------
#[test]
fn begin_gate_and_mod_conf_seat() {
    let mut m = RnaModule::new();
    // cc:478-479: the invalid fqn rejects before the seat-init
    assert!(!m.begin("dummy"), "begin rejects invalid fqn (ground cc:794)");
    assert!(!m.has_mod_conf(), "no seat on rejection");

    // cc:481-482: the valid fqn seats the config (ground cc:796)
    assert!(m.begin("rna"), "begin accepts rna");
    assert!(m.has_mod_conf(), "mod_conf seat initialized after begin");

    // the seat rides the ground NSDMI defaults (rna_config.rs:45-58)
    let path = m.mod_conf_field(|c| c.rna_conf_path.clone());
    assert_eq!(path.as_deref(), Some(""), "rna_conf_path defaults empty");
    let logger = m.mod_conf_field(|c| c.enable_logger);
    assert_eq!(logger, Some(true), "enable_logger defaults true (h:38)");
    let idle = m.mod_conf_field(|c| c.log_when_idle);
    assert_eq!(idle, Some(false), "log_when_idle defaults false (h:39)");

    // a second begin() does NOT re-seat (the cc:481 !mod_conf guard)
    assert!(m.begin("rna.tcp_fingerprints"), "second begin accepted");
    assert!(m.has_mod_conf(), "seat survives re-begin");
}

// ---------------------------------------------------------------------------
// (e) end() gates — null mod_conf -> false; valid fqn -> true. The rna-arm
// run-flag legs land (TRACK_ON_SYN/IP_FRAGS_ONLY ARE ported —
// snort_configp.rs:157-158/:2934-2946; the deferral premise is refuted).
// No warning fires here: a fresh SnortConfig has ip_frags_only false.
// ---------------------------------------------------------------------------
#[test]
fn end_gates_and_run_flags() {
    let mut m = RnaModule::new();
    // cc:647-648: null mod_conf -> false (ground cc:795: end before begin)
    assert!(!m.end("rna", 0, None), "end rejects with null mod_conf");

    // seat the config, then the invalid-fqn leg
    assert!(m.begin("rna"), "begin seats config");
    assert!(!m.end("dummy", 0, None), "end rejects invalid fqn");

    // cc:652-653: the rna arm with a null SnortConfig -> false
    assert!(!m.end("rna", 0, None), "rna arm with null sc rejects");

    // cc:655: the rna arm sets RUN_FLAG__TRACK_ON_SYN (ground cc:830-835)
    let mut sc = SnortConfig::default();
    assert!(!sc.track_on_syn(), "flag clear before end");
    assert!(m.end("rna", 0, Some(&mut sc)), "rna arm end accepted");
    assert!(sc.track_on_syn(), "RUN_FLAG__TRACK_ON_SYN set (cc:655)");

    // a non-rna valid fqn with the seat: true, no run-flag side effects
    assert!(m.end("rna.tcp_fingerprints", 0, Some(&mut sc)), "fp fqn end accepted");

    // the h:123 fingerprint accumulator rides the default state
    assert_eq!(m.fingerprint().fpid, 0, "accumulator default fpid");
    assert!(m.fingerprint().user_agent.is_empty(), "accumulator default ua");
}

// ---------------------------------------------------------------------------
// (b)+(c) set() module-config legs — rna_conf_path (existing path: field
// set, NO warning), enable_logger, log_when_idle. set() runs AFTER begin()
// (the ground unit-test order, cc:796-800); the pre-begin set() legs ride
// the documented quirk guard (rna_module.rs set() docs).
// ---------------------------------------------------------------------------
#[test]
fn set_module_config_legs() {
    static CONF_PATH_P: Parameter = Parameter {
        name: Some("rna_conf_path"),
        ptype: PtType::PtString,
        deflt: None,
    };
    static LOGGER_P: Parameter = Parameter {
        name: Some("enable_logger"),
        ptype: PtType::PtBool,
        deflt: Some("true"),
    };
    static IDLE_P: Parameter = Parameter {
        name: Some("log_when_idle"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    };

    let mut m = RnaModule::new();
    assert!(m.begin("rna"), "begin seats config");

    // cc:534-537: rna_conf_path = string(v.get_string()) — the &[u8] fold
    // (value.rs:265). An EXISTING path (the ground file itself) -> no
    // stat warning (cc:538 stat succeeds).
    let existing = format!("{}/rna_module.cc", GROUND_DIR());
    let mut v = Value::from_str(&existing);
    v.set_param(&CONF_PATH_P);
    assert!(m.set(None, &v), "set rna_conf_path returns true (cc:800)");
    let got = m.mod_conf_field(|c| c.rna_conf_path.clone());
    assert_eq!(got.as_deref(), Some(existing.as_str()), "rna_conf_path field set");

    // cc:543-544: enable_logger = v.get_bool()
    let mut v = Value::from_bool(false);
    v.set_param(&LOGGER_P);
    assert!(m.set(None, &v), "set enable_logger returns true");
    assert_eq!(m.mod_conf_field(|c| c.enable_logger), Some(false), "enable_logger leg");

    // cc:545-546: log_when_idle = v.get_bool()
    let mut v = Value::from_bool(true);
    v.set_param(&IDLE_P);
    assert!(m.set(None, &v), "set log_when_idle returns true");
    assert_eq!(m.mod_conf_field(|c| c.log_when_idle), Some(true), "log_when_idle leg");

    // an unmatched param key falls through to the cc:642 return true
    static BOGUS_P: Parameter = Parameter {
        name: Some("bogus_key"),
        ptype: PtType::PtString,
        deflt: None,
    };
    let mut v = Value::from_str("x");
    v.set_param(&BOGUS_P);
    assert!(m.set(None, &v), "unmatched key falls through to true (cc:642)");
}

// ---------------------------------------------------------------------------
// (b) stat warning + the cc:659 ip_frags_only warning — THE ONLY test in
// this binary that emits warnings (the C50 lone-warn precedent); both
// warning legs run here as sequential phases on THIS thread.
// ---------------------------------------------------------------------------
#[test]
fn stat_and_runflag_warnings() {
    static WARNS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    struct Sink;
    impl WarningSink for Sink {
        fn on_warning(&self, text: &str) {
            if let Ok(mut g) = WARNS.lock() {
                g.push(text.to_string());
            }
        }
    }
    set_warning_sink(Box::new(Sink));

    // Phase 1 — cc:536-541: a MISSING rna.conf path warns with the cc:540
    // text verbatim (the %s -> Arg::S fold; the C48 bridge route).
    let mut m = RnaModule::new();
    assert!(m.begin("rna"), "phase1 begin");
    static CONF_PATH_P: Parameter = Parameter {
        name: Some("rna_conf_path"),
        ptype: PtType::PtString,
        deflt: None,
    };
    let missing = "/nonexistent_c51_twin_dir/rna.conf";
    let mut v = Value::from_str(missing);
    v.set_param(&CONF_PATH_P);
    assert!(m.set(None, &v), "phase1 set returns true even on missing path");
    // the field is still set (the warning does not block the assignment)
    let got = m.mod_conf_field(|c| c.rna_conf_path.clone());
    assert_eq!(got.as_deref(), Some(missing), "field set despite missing path");
    {
        let g = WARNS.lock().unwrap_or_else(|e| e.into_inner());
        let expected = format!(
            "WARNING: Missing/Incorrect 'rna.conf' path : \"{missing}\", using system defaults\n"
        );
        assert!(
            g.contains(&expected),
            "cc:540 stat warning captured; got {:?}",
            g.as_slice()
        );
    }

    // Phase 2 — cc:657-661: ip_frags_only set -> warn + clear.
    let mut sc = SnortConfig::default();
    sc.set_run_flags(RUN_FLAG__IP_FRAGS_ONLY);
    assert!(sc.ip_frags_only(), "phase2 precondition");
    assert!(m.end("rna", 0, Some(&mut sc)), "phase2 end accepted");
    assert!(!sc.ip_frags_only(), "cc:660 flag cleared");
    {
        let g = WARNS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            g.contains(&"RNA: Disabling stream.ip_frags_only option!\n".to_string()),
            "cc:659 ip_frags_only warning captured; got {:?}",
            g.as_slice()
        );
    }
}