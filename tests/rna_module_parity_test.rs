// rna_module_parity_test.rs — C51 twin: the rna_module dependency-free
// core (is_valid_fqn cc:776-782, set() module-config legs cc:534-546,
// begin()/end() gates cc:476-482/cc:645-668). U8 additions: the
// set() fingerprint-accumulation branch (cc:553-641: the deviceinfo
// seat + mirrors, the fingerprint-only legs, the user_agent
// early-return quirk, the substring push, the smb narrowing, the
// cc:639-640 unknown-key false, the dump_file control-flow fold).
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
use snort3::network_inspectors::rna::rna_fingerprint::UserAgentInfoType;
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

// ===========================================================================
// U8 — the set() fingerprint-accumulation branch (cc:553-641)
// ===========================================================================

// ---------------------------------------------------------------------------
// helper: build a Value with a named parameter of the given type
// ---------------------------------------------------------------------------
static FPID_P: Parameter = Parameter {
    name: Some("fpid"),
    ptype: PtType::PtInt,
    deflt: None,
};
static TYPE_P: Parameter = Parameter {
    name: Some("type"),
    ptype: PtType::PtInt,
    deflt: None,
};
static UUID_P: Parameter = Parameter {
    name: Some("uuid"),
    ptype: PtType::PtString,
    deflt: None,
};
static TCP_WINDOW_P: Parameter = Parameter {
    name: Some("tcp_window"),
    ptype: PtType::PtString,
    deflt: None,
};
static UA_TYPE_P: Parameter = Parameter {
    name: Some("ua_type"),
    ptype: PtType::PtEnum,
    deflt: None,
};
static USER_AGENT_P: Parameter = Parameter {
    name: Some("user_agent"),
    ptype: PtType::PtString,
    deflt: None,
};
static SUBSTRING_P: Parameter = Parameter {
    name: Some("substring"),
    ptype: PtType::PtString,
    deflt: None,
};
static MAJOR_P: Parameter = Parameter {
    name: Some("major"),
    ptype: PtType::PtInt,
    deflt: None,
};
static MINOR_P: Parameter = Parameter {
    name: Some("minor"),
    ptype: PtType::PtInt,
    deflt: None,
};
static FLAGS_P: Parameter = Parameter {
    name: Some("flags"),
    ptype: PtType::PtInt,
    deflt: None,
};
static SERVICE_TYPE_P: Parameter = Parameter {
    name: Some("service_type"),
    ptype: PtType::PtString,
    deflt: None,
};
static DUMP_FILE_P: Parameter = Parameter {
    name: Some("dump_file"),
    ptype: PtType::PtString,
    deflt: None,
};
static BOGUS_FP_P: Parameter = Parameter {
    name: Some("bogus_fp_key"),
    ptype: PtType::PtString,
    deflt: None,
};

const DEVICEINFO_FQN: &str = "rna.deviceinfo_fingerprints";
const TCP_FQN: &str = "rna.tcp_fingerprints";

// ---------------------------------------------------------------------------
// (a) the deviceinfo_fingerprint seat present + Default zero-init
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_seat_present_and_default() {
    let m = RnaModule::new();
    let di = m.deviceinfo_fingerprint();
    assert_eq!(di.fpid, 0, "seat default fpid (h:65 flattened base)");
    assert_eq!(di.fp_type, 0, "seat default fp_type");
    assert_eq!(di.fpuuid, "", "seat default fpuuid");
    assert_eq!(di.service_type, "", "seat default service_type");
    assert_eq!(di.manufacturer_pattern, "", "seat default manufacturer_pattern");
    assert_eq!(di.manufacturer, "", "seat default manufacturer");
    assert_eq!(di.model_pattern, "", "seat default model_pattern");
    assert_eq!(di.model, "", "seat default model");
    assert_eq!(di.devicename_pattern, "", "seat default devicename_pattern");
    assert_eq!(di.devicename, "", "seat default devicename");
    assert_eq!(di.version_pattern, "", "seat default version_pattern");
    assert_eq!(di.version_value, "", "seat default version_value");
    assert_eq!(di.mac_addr, "", "seat default mac_addr");
    assert_eq!(di.cpe_prefix, "", "seat default cpe_prefix");
    assert_eq!(di.cpe_postfix, "", "seat default cpe_postfix");
}

// ---------------------------------------------------------------------------
// (b) fpid/type/uuid on the deviceinfo fqn DUAL-WRITE (cc:557-574); on the
// tcp fqn they write the accumulator ONLY
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_mirror_legs() {
    // cc:560-561: deviceinfo fqn -> BOTH seats
    let mut m = RnaModule::new();
    let mut v = Value::from_u64(42);
    v.set_param(&FPID_P);
    assert!(m.set(Some(DEVICEINFO_FQN), &v), "fpid set true (cc:642)");
    assert_eq!(m.fingerprint().fpid, 42, "fingerprint.fpid written (cc:559)");
    assert_eq!(
        m.deviceinfo_fingerprint().fpid,
        42,
        "deviceinfo_fingerprint.fpid mirrored (cc:560-561)"
    );

    // cc:566-567: type mirror
    let mut v = Value::from_u64(7);
    v.set_param(&TYPE_P);
    assert!(m.set(Some(DEVICEINFO_FQN), &v), "type set true");
    assert_eq!(m.fingerprint().fp_type, 7, "fingerprint.fp_type written (cc:565)");
    assert_eq!(
        m.deviceinfo_fingerprint().fp_type,
        7,
        "deviceinfo fp_type mirrored (cc:566-567)"
    );

    // cc:572-573: uuid mirror (the &[u8] fold)
    let mut v = Value::from_str("uuid-xyz");
    v.set_param(&UUID_P);
    assert!(m.set(Some(DEVICEINFO_FQN), &v), "uuid set true");
    assert_eq!(
        m.fingerprint().fpuuid,
        "uuid-xyz",
        "fingerprint.fpuuid written (cc:571)"
    );
    assert_eq!(
        m.deviceinfo_fingerprint().fpuuid,
        "uuid-xyz",
        "deviceinfo fpuuid mirrored (cc:572-573)"
    );

    // tcp fqn: NO mirror (the cc:560 strstr fails)
    let mut m2 = RnaModule::new();
    let mut v = Value::from_u64(99);
    v.set_param(&FPID_P);
    assert!(m2.set(Some(TCP_FQN), &v), "tcp fpid set true");
    assert_eq!(m2.fingerprint().fpid, 99, "tcp fpid written");
    assert_eq!(
        m2.deviceinfo_fingerprint().fpid,
        0,
        "tcp fqn leaves the deviceinfo seat untouched (cc:560 strstr false)"
    );

    // null fqn (the ground cc:553 `fqn and`): the branch never fires ->
    // cc:642 true, nothing written
    let mut v = Value::from_u64(5);
    v.set_param(&FPID_P);
    assert!(m2.set(None, &v), "null fqn falls through to true (cc:642)");
    assert_eq!(m2.fingerprint().fpid, 99, "null fqn wrote nothing");

    // non-family fqn: the guard fails -> cc:642 true, nothing written
    let mut v = Value::from_u64(5);
    v.set_param(&FPID_P);
    assert!(m2.set(Some("rna"), &v), "non-family fqn falls through");
    assert_eq!(m2.fingerprint().fpid, 99, "non-family fqn wrote nothing");
}

// ---------------------------------------------------------------------------
// (c) tcp_window writes the accumulator ONLY (cc:577-578, no mirror)
// ---------------------------------------------------------------------------
#[test]
fn fingerprint_only_legs() {
    let mut m = RnaModule::new();
    let mut v = Value::from_str("255");
    v.set_param(&TCP_WINDOW_P);
    assert!(m.set(Some(TCP_FQN), &v), "tcp_window set true");
    assert_eq!(
        m.fingerprint().tcp_window,
        "255",
        "fingerprint.tcp_window written (cc:577-578)"
    );
    // the deviceinfo seat carries no tcp_window field; assert the mirrors
    // the deviceinfo legs share (fpid/fp_type/fpuuid) stayed untouched
    let di = m.deviceinfo_fingerprint();
    assert_eq!(di.fpid, 0, "no deviceinfo side effect (fpid)");
    assert_eq!(di.fp_type, 0, "no deviceinfo side effect (fp_type)");
    assert_eq!(di.fpuuid, "", "no deviceinfo side effect (fpuuid)");

    // the strstr guard admits the ua sub-fqn (cc:554 substring, NOT the
    // is_valid_fqn strcmp chain)
    let mut v = Value::from_u64(3);
    v.set_param(&FPID_P);
    assert!(
        m.set(Some("rna.ua_fingerprints.user_agent"), &v),
        "ua sub-fqn enters the branch (strstr cc:554)"
    );
    assert_eq!(
        m.fingerprint().fpid,
        3,
        "sub-fqn fpid written (substring guard)"
    );
}

// ---------------------------------------------------------------------------
// (d) service_type writes deviceinfo_fingerprint ONLY (cc:615-616); the
// fingerprint accumulator has no such field — assert the shared mirror
// fields stayed untouched (the leg is deviceinfo-ONLY in the ground)
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_only_leg() {
    let mut m = RnaModule::new();
    let mut v = Value::from_str("HTTP");
    v.set_param(&SERVICE_TYPE_P);
    assert!(m.set(Some(DEVICEINFO_FQN), &v), "service_type set true");
    assert_eq!(
        m.deviceinfo_fingerprint().service_type,
        "HTTP",
        "deviceinfo.service_type written (cc:615-616)"
    );
    // the ground has NO fingerprint-side arm for service_type; the
    // accumulator's mirror fields must be untouched
    assert_eq!(m.fingerprint().fpid, 0, "service_type left fingerprint.fpid");
    assert_eq!(m.fingerprint().fp_type, 0, "service_type left fingerprint.fp_type");
    assert_eq!(m.fingerprint().fpuuid, "", "service_type left fingerprint.fpuuid");
}

// ---------------------------------------------------------------------------
// (e) user_agent EARLY-RETURNS true WITHOUT writing (cc:595-596 ground
// quirk, preserved verbatim)
// ---------------------------------------------------------------------------
#[test]
fn user_agent_early_return_quirk() {
    let mut m = RnaModule::new();
    let mut v = Value::from_str("Mozilla/5.0");
    v.set_param(&USER_AGENT_P);
    assert!(
        m.set(Some("rna.ua_fingerprints"), &v),
        "user_agent key early-returns true (cc:595-596 quirk)"
    );
    assert!(
        m.fingerprint().user_agent.is_empty(),
        "the early return writes NOTHING (ground quirk)"
    );
}

// ---------------------------------------------------------------------------
// (f) substring emplace_back (cc:597-604). The cc:601-602 null-return-false
// arm is MEASURED DEAD in the ground (get_string = str.c_str() of a
// std::string, value.h:167-168 — never null; the ground's own cppcheck
// suppress cc:600 reads knownConditionTrueFalse) and inexpressible on the
// port &[u8]; the fold lands the cc:603 push unconditionally.
// ---------------------------------------------------------------------------
#[test]
fn substring_push_leg() {
    let mut m = RnaModule::new();
    let mut v = Value::from_str("part-one");
    v.set_param(&SUBSTRING_P);
    assert!(m.set(Some("rna.ua_fingerprints"), &v), "substring set true");
    let mut v = Value::from_str("part-two");
    v.set_param(&SUBSTRING_P);
    assert!(m.set(Some("rna.ua_fingerprints"), &v), "second substring true");
    assert_eq!(
        m.fingerprint().user_agent,
        vec!["part-one".to_string(), "part-two".to_string()],
        "emplace_back order preserved (cc:603)"
    );
}

// ---------------------------------------------------------------------------
// (g) smb major/minor NARROWING (cc:609-612): the ground assigns
// get_uint32() to uint16_t (h:153-154) — C implicit truncation; the port
// fields are u16 (rna_fingerprint.rs:273/275) so `as u16` rides the same
// truncation. flags is h:155 uint32_t — direct.
// ---------------------------------------------------------------------------
#[test]
fn smb_narrowing_leg() {
    let mut m = RnaModule::new();
    // 65537 = 0x1_0001 -> as u16 = 1 (the C truncation)
    let mut v = Value::from_u64(65537);
    v.set_param(&MAJOR_P);
    assert!(m.set(Some("rna.smb_fingerprints"), &v), "major set true");
    assert_eq!(
        m.fingerprint().smb_major,
        1,
        "smb_major truncated u32->u16 (cc:609-610, h:153 uint16_t)"
    );

    let mut v = Value::from_u64(131073); // 0x2_0001 -> 1
    v.set_param(&MINOR_P);
    assert!(m.set(Some("rna.smb_fingerprints"), &v), "minor set true");
    assert_eq!(
        m.fingerprint().smb_minor,
        1,
        "smb_minor truncated u32->u16 (cc:611-612, h:154 uint16_t)"
    );

    // flags stays full u32 (h:155)
    let mut v = Value::from_u64(0xDEADBEEF);
    v.set_param(&FLAGS_P);
    assert!(m.set(Some("rna.smb_fingerprints"), &v), "flags set true");
    assert_eq!(
        m.fingerprint().smb_flags,
        0xDEADBEEF,
        "smb_flags full u32 (cc:613-614, h:155 uint32_t)"
    );
}

// ---------------------------------------------------------------------------
// (h) ua_type cast fold (cc:589-590) + the cc:639-640 unknown-key false +
// the dump_file control-flow consumption (cc:547-552 seat deferred)
// ---------------------------------------------------------------------------
#[test]
fn ua_type_cast_and_unknown_key() {
    let mut m = RnaModule::new();

    // cc:589-590: (UserAgentInfoType)v.get_uint8() folds to the 0..3 match
    let mut v = Value::from_u64(2);
    v.set_param(&UA_TYPE_P);
    assert!(m.set(Some("rna.ua_fingerprints"), &v), "ua_type set true");
    assert_eq!(
        m.fingerprint().ua_type,
        UserAgentInfoType::JAIL_BROKEN_INFO,
        "ua_type cast fold (cc:589-590)"
    );

    // cc:639-640: an unknown key under a family fqn returns FALSE (the
    // module-config keys above never reach it — the else-if chain ate
    // them first; verified by the C51 bogus-key-true test above on a
    // non-family fqn)
    let mut v = Value::from_str("x");
    v.set_param(&BOGUS_FP_P);
    assert!(
        !m.set(Some(TCP_FQN), &v),
        "unknown key under family fqn returns false (cc:639-640)"
    );

    // cc:547-552: the dump_file leg is CONSUMED (control flow) — the
    // seat write stays deferred, but the key must NOT hit the cc:639-640
    // false arm under a family fqn
    let mut v = Value::from_str("/tmp/dump");
    v.set_param(&DUMP_FILE_P);
    assert!(
        m.set(Some(TCP_FQN), &v),
        "dump_file key consumed before the family branch (cc:547-552)"
    );
}