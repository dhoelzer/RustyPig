// sip_module_impls_parity_test.rs — Phase 3 unit 17 twin.
//
// TWIN-FROM-GROUND LAW: every face below RE-PARSES the ground files at test
// time and compares against the landed Rust faces in
// src/service_inspectors/sip/sip_module_impls.rs. No remembered values.
//
// Ground: /opt/data/snort3-src/src/service_inspectors/sip/sip_module.h
//          101 L / 3,385 B / md5 981f52aef4a7812a309c8bf4b00066f7
//         /opt/data/snort3-src/src/service_inspectors/sip/sip_module.cc
//          310 L / 11,813 B / md5 ee1f5d0b1ab5b5ce59616dd1c4ff4fec
//         /opt/data/snort3-src/src/service_inspectors/sip/sip_config.h
//          132 L / 4,332 B / md5 0751daadf7897b73730d08140464acb0

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/sip/sip_module.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/sip/sip_module.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CFG() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/sip/sip_config.h", ground_base())).as_str()
}

fn read_str(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn read_bytes(p: &str) -> Vec<u8> {
    fs::read(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

// ---- house std-only MD5 (same posture as tests/normalize_impls_parity_test.rs) ----

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(data: &[u8]) -> String {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & cc) | ((!bb) & dd), i),
                1 => ((dd & bb) | ((!dd) & cc), (5 * i + 1) % 16),
                2 => (bb ^ cc ^ dd, (3 * i + 5) % 16),
                _ => (cc ^ (bb | ((!dd) | 0)), (7 * i) % 16),
            };
            let f = f.wrapping_add(aa).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            aa = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::new();
    for w in [a, b, c, d] {
        out.push_str(&format!("{:08x}", w.to_le_bytes().iter().fold(0u32, |_, _| w)));
    }
    // simpler: hex-encode the four LE words
    let mut s = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            s.push_str(&format!("{:02x}", byte));
        }
    }
    let _ = out;
    s
}

fn ground_file(p: &str) -> String {
    read_str(p)
}

// ---------------------------------------------------------------------------

#[test]
fn ground_identity_h() {
    let b = read_bytes(GROUND_H());
    assert_eq!(b.len(), 3385);
    assert_eq!(read_str(GROUND_H()).lines().count(), 101);
    assert_eq!(md5_hex(&b), "981f52aef4a7812a309c8bf4b00066f7");
}

#[test]
fn ground_identity_cc() {
    let b = read_bytes(GROUND_CC());
    assert_eq!(b.len(), 11813);
    assert_eq!(read_str(GROUND_CC()).lines().count(), 310);
    assert_eq!(md5_hex(&b), "ee1f5d0b1ab5b5ce59616dd1c4ff4fec");
}

#[test]
fn ground_identity_cfg() {
    let b = read_bytes(GROUND_CFG());
    assert_eq!(b.len(), 4332);
    assert_eq!(read_str(GROUND_CFG()).lines().count(), 132);
    assert_eq!(md5_hex(&b), "0751daadf7897b73730d08140464acb0");
}

/// Re-parse the ground `#define SIP_EVENT_<NAME> <n>` ladder from sip_module.h
/// (skipping the commented-out id 1 at h :31).
fn ground_event_ids(h: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in h.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define SIP_EVENT_") {
            let mut it = rest.split_whitespace();
            let name = it.next().unwrap();
            let val = it.next().unwrap();
            // skip non-numeric (SIP_EVENT_*_STR lives in the .cc, not here)
            if let Ok(n) = val.parse::<u32>() {
                out.push((format!("SIP_EVENT_{name}"), n));
            }
        }
    }
    out
}

#[test]
fn event_ids_match_ground() {
    let h = ground_file(GROUND_H());
    let ids = ground_event_ids(&h);
    // h :32-:57 — 26 ids, 2..27 (id 1 deprecated/commented)
    assert_eq!(ids.len(), 26);
    for (i, (name, n)) in ids.iter().enumerate() {
        assert_eq!(*n, 2 + i as u32, "ground id {name}");
    }
    use snort3::service_inspectors::sip::sip_module_impls::*;
    assert_eq!(SIP_EVENT_EMPTY_REQUEST_URI, ids[0].1);
    assert_eq!(SIP_EVENT_MAX_DIALOGS_IN_A_SESSION, ids[25].1);
    // every rust const appears in the ground ladder
    for (name, n) in &ids {
        let rust_val = match name.as_str() {
            "SIP_EVENT_EMPTY_REQUEST_URI" => SIP_EVENT_EMPTY_REQUEST_URI,
            "SIP_EVENT_BAD_URI" => SIP_EVENT_BAD_URI,
            "SIP_EVENT_EMPTY_CALL_ID" => SIP_EVENT_EMPTY_CALL_ID,
            "SIP_EVENT_BAD_CALL_ID" => SIP_EVENT_BAD_CALL_ID,
            "SIP_EVENT_BAD_CSEQ_NUM" => SIP_EVENT_BAD_CSEQ_NUM,
            "SIP_EVENT_BAD_CSEQ_NAME" => SIP_EVENT_BAD_CSEQ_NAME,
            "SIP_EVENT_EMPTY_FROM" => SIP_EVENT_EMPTY_FROM,
            "SIP_EVENT_BAD_FROM" => SIP_EVENT_BAD_FROM,
            "SIP_EVENT_EMPTY_TO" => SIP_EVENT_EMPTY_TO,
            "SIP_EVENT_BAD_TO" => SIP_EVENT_BAD_TO,
            "SIP_EVENT_EMPTY_VIA" => SIP_EVENT_EMPTY_VIA,
            "SIP_EVENT_BAD_VIA" => SIP_EVENT_BAD_VIA,
            "SIP_EVENT_EMPTY_CONTACT" => SIP_EVENT_EMPTY_CONTACT,
            "SIP_EVENT_BAD_CONTACT" => SIP_EVENT_BAD_CONTACT,
            "SIP_EVENT_BAD_CONTENT_LEN" => SIP_EVENT_BAD_CONTENT_LEN,
            "SIP_EVENT_MULTI_MSGS" => SIP_EVENT_MULTI_MSGS,
            "SIP_EVENT_MISMATCH_CONTENT_LEN" => SIP_EVENT_MISMATCH_CONTENT_LEN,
            "SIP_EVENT_INVALID_CSEQ_NAME" => SIP_EVENT_INVALID_CSEQ_NAME,
            "SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK" => SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK,
            "SIP_EVENT_AUTH_INVITE_DIFF_SESSION" => SIP_EVENT_AUTH_INVITE_DIFF_SESSION,
            "SIP_EVENT_BAD_STATUS_CODE" => SIP_EVENT_BAD_STATUS_CODE,
            "SIP_EVENT_EMPTY_CONTENT_TYPE" => SIP_EVENT_EMPTY_CONTENT_TYPE,
            "SIP_EVENT_INVALID_VERSION" => SIP_EVENT_INVALID_VERSION,
            "SIP_EVENT_MISMATCH_METHOD" => SIP_EVENT_MISMATCH_METHOD,
            "SIP_EVENT_UNKOWN_METHOD" => SIP_EVENT_UNKOWN_METHOD,
            "SIP_EVENT_MAX_DIALOGS_IN_A_SESSION" => SIP_EVENT_MAX_DIALOGS_IN_A_SESSION,
            other => panic!("unmapped {other}"),
        };
        assert_eq!(rust_val, *n, "{name}");
    }
}

#[test]
fn name_and_help_match_ground() {
    let h = ground_file(GROUND_H());
    use snort3::service_inspectors::sip::sip_module_impls::*;
    let mut name: Option<&str> = None;
    let mut help: Option<&str> = None;
    for line in h.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define SIP_NAME ") {
            name = Some(rest.trim().trim_matches('"'));
        }
        if let Some(rest) = t.strip_prefix("#define SIP_HELP ") {
            help = Some(rest.trim().trim_matches('"'));
        }
    }
    assert_eq!(Some(SIP_NAME), name);
    assert_eq!(Some(SIP_HELP), help);
}

/// Re-parse the ground `#define <NAME> "msg"` rule-message block from
/// sip_module.cc (cc :34-:59).
fn ground_rule_msgs(cc: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in cc.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define SIP_EVENT_") {
            // rest is like: EMPTY_REQUEST_URI_STR  "empty request URI"
            let name = rest.split_whitespace().next().unwrap();
            if let Some((_nm, val)) = rest.split_once('"') {
                if let Some((msg, _)) = val.split_once('"') {
                    out.push((format!("SIP_EVENT_{name}"), msg.to_string()));
                }
            }
        }
    }
    out
}

#[test]
fn rule_msgs_match_ground() {
    let cc = ground_file(GROUND_CC());
    let msgs = ground_rule_msgs(&cc);
    // cc :34-:59 — 26 *_STR defines
    assert_eq!(msgs.len(), 26);
    use snort3::service_inspectors::sip::sip_module_impls::*;
    let rust_map: Vec<(&str, &str)> = vec![
        ("SIP_EVENT_EMPTY_REQUEST_URI_STR", SIP_EVENT_EMPTY_REQUEST_URI_STR),
        ("SIP_EVENT_BAD_URI_STR", SIP_EVENT_BAD_URI_STR),
        ("SIP_EVENT_EMPTY_CALL_ID_STR", SIP_EVENT_EMPTY_CALL_ID_STR),
        ("SIP_EVENT_BAD_CALL_ID_STR", SIP_EVENT_BAD_CALL_ID_STR),
        ("SIP_EVENT_BAD_CSEQ_NUM_STR", SIP_EVENT_BAD_CSEQ_NUM_STR),
        ("SIP_EVENT_BAD_CSEQ_NAME_STR", SIP_EVENT_BAD_CSEQ_NAME_STR),
        ("SIP_EVENT_EMPTY_FROM_STR", SIP_EVENT_EMPTY_FROM_STR),
        ("SIP_EVENT_BAD_FROM_STR", SIP_EVENT_BAD_FROM_STR),
        ("SIP_EVENT_EMPTY_TO_STR", SIP_EVENT_EMPTY_TO_STR),
        ("SIP_EVENT_BAD_TO_STR", SIP_EVENT_BAD_TO_STR),
        ("SIP_EVENT_EMPTY_VIA_STR", SIP_EVENT_EMPTY_VIA_STR),
        ("SIP_EVENT_BAD_VIA_STR", SIP_EVENT_BAD_VIA_STR),
        ("SIP_EVENT_EMPTY_CONTACT_STR", SIP_EVENT_EMPTY_CONTACT_STR),
        ("SIP_EVENT_BAD_CONTACT_STR", SIP_EVENT_BAD_CONTACT_STR),
        ("SIP_EVENT_BAD_CONTENT_LEN_STR", SIP_EVENT_BAD_CONTENT_LEN_STR),
        ("SIP_EVENT_MULTI_MSGS_STR", SIP_EVENT_MULTI_MSGS_STR),
        ("SIP_EVENT_MISMATCH_CONTENT_LEN_STR", SIP_EVENT_MISMATCH_CONTENT_LEN_STR),
        ("SIP_EVENT_INVALID_CSEQ_NAME_STR", SIP_EVENT_INVALID_CSEQ_NAME_STR),
        ("SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK_STR", SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK_STR),
        ("SIP_EVENT_AUTH_INVITE_DIFF_SESSION_STR", SIP_EVENT_AUTH_INVITE_DIFF_SESSION_STR),
        ("SIP_EVENT_BAD_STATUS_CODE_STR", SIP_EVENT_BAD_STATUS_CODE_STR),
        ("SIP_EVENT_EMPTY_CONTENT_TYPE_STR", SIP_EVENT_EMPTY_CONTENT_TYPE_STR),
        ("SIP_EVENT_INVALID_VERSION_STR", SIP_EVENT_INVALID_VERSION_STR),
        ("SIP_EVENT_MISMATCH_METHOD_STR", SIP_EVENT_MISMATCH_METHOD_STR),
        ("SIP_EVENT_UNKOWN_METHOD_STR", SIP_EVENT_UNKOWN_METHOD_STR),
        ("SIP_EVENT_MAX_DIALOGS_IN_A_SESSION_STR", SIP_EVENT_MAX_DIALOGS_IN_A_SESSION_STR),
    ];
    for (name, msg) in &msgs {
        let rust_msg = rust_map
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("unmapped {name}"))
            .1;
        assert_eq!(rust_msg, msg, "{name}");
    }
}

#[test]
fn default_methods_matches_ground() {
    let cc = ground_file(GROUND_CC());
    // cc :61 `#define default_methods "..."`
    let mut gm: Option<String> = None;
    for line in cc.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define default_methods ") {
            let rest = rest.trim();
            // rest is exactly: "invite cancel ... replace"
            if rest.starts_with('"') && rest.ends_with('"') {
                gm = Some(rest.trim_matches('"').to_string());
            }
        }
    }
    use snort3::service_inspectors::sip::sip_module_impls::*;
    assert_eq!(Some(DEFAULT_METHODS), gm.as_deref());
}

/// Re-parse the ground `s_params[]` table (cc :63-:117): rows of the form
/// `{ "name", PT_TYPE, range, "default", ... },`.
fn ground_params(cc: &str) -> Vec<(String, String, Option<String>)> {
    let mut rows = Vec::new();
    let mut inside = false;
    for line in cc.lines() {
        let t = line.trim();
        if t.starts_with("static const Parameter s_params[]") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if t.starts_with("};") {
            break;
        }
        if t.starts_with("//") || t.is_empty() || t == "{" {
            continue;
        }
        // join continuation lines: a row may span lines; gather until ';'
        // Simple posture: only single-line rows exist in this table.
        if let Some(rest) = t.strip_prefix('{') {
            // rows may span lines; ground rows here are single-line up to the
            // default token, then the help string continues on the next line.
            let mut it = rest.split(',');
            let name = it.next().unwrap().trim().trim_matches('"').to_string();
            let mut ptype = it.next().unwrap().trim().to_string();
            ptype = ptype.trim_start_matches("Parameter::").to_string();
            let _range = it.next().unwrap().trim().to_string();
            let deflt = it.next().unwrap().trim();
            let deflt = if deflt.starts_with('"') {
                Some(deflt.trim_matches('"').to_string())
            } else {
                None
            };
            rows.push((name, ptype, deflt));
        }
    }
    rows
}

#[test]
fn params_shape_matches_ground() {
    let cc = ground_file(GROUND_CC());
    let rows = ground_params(&cc);
    // 17 real rows + terminator row { PT_MAX, ... } = 18
    assert_eq!(rows.len(), 18);
    assert_eq!(rows[17].0, "nullptr"); // terminator: { nullptr, PT_MAX, ... }
    use snort3::service_inspectors::sip::sip_module_impls::*;
    for (name, ptype, deflt) in &rows[..17] {
        let rp = SIP_PARAMS
            .iter()
            .find(|p| p.name == Some(name.as_str()))
            .unwrap_or_else(|| panic!("rust missing param {name}"));
        let expect_ptype = match ptype.as_str() {
            "PT_BOOL" => snort3::framework::parameter::Type::PtBool,
            "PT_INT" => snort3::framework::parameter::Type::PtInt,
            "PT_STRING" => snort3::framework::parameter::Type::PtString,
            other => panic!("unknown ground ptype {other}"),
        };
        assert_eq!(rp.ptype, expect_ptype, "{name} ptype");
        // default: ground "methods" row references the default_methods macro
        let expect_deflt = if ptype == "PT_STRING" {
            DEFAULT_METHODS.to_string()
        } else {
            deflt.clone().unwrap_or_default()
        };
        assert_eq!(rp.deflt.unwrap_or(""), expect_deflt, "{name} default");
    }
    assert!(SIP_PARAMS[17].name.is_none());
    assert_eq!(SIP_PARAMS[17].ptype, snort3::framework::parameter::Type::PtMax);
}

/// Re-parse the ground `sip_rules[]` table (cc :119-:149).
fn ground_rules(cc: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let mut inside = false;
    for line in cc.lines() {
        let t = line.trim();
        if t.starts_with("static const RuleMap sip_rules[]") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if t.starts_with("};") {
            break;
        }
        if t.starts_with("//") || t.is_empty() || t == "{" || t.starts_with("{ 0") {
            continue;
        }
        // e.g. { SIP_EVENT_EMPTY_REQUEST_URI, SIP_EVENT_EMPTY_REQUEST_URI_STR },
        if let Some(rest) = t.strip_prefix('{') {
            let parts: Vec<&str> = rest.split(',').collect();
            let sid = parts[0].trim().to_string();
            let msg = parts[1]
                .trim()
                .trim_end_matches('}')
                .trim()
                .trim_matches(',')
                .trim()
                .trim_matches('"')
                .trim()
                .to_string();
            rows.push((sid, msg));
        }
    }
    rows
}

#[test]
fn rules_shape_matches_ground() {
    let cc = ground_file(GROUND_CC());
    let rows = ground_rules(&cc);
    assert_eq!(rows.len(), 26);
    use snort3::service_inspectors::sip::sip_module_impls::*;
    for (i, (sid, msg)) in rows.iter().enumerate() {
        // sid name -> id via the event-id ladder
        let h = ground_file(GROUND_H());
        let ids = ground_event_ids(&h);
        let expect_id = ids
            .iter()
            .find(|(n, _)| *n == *sid)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("unmapped sid {sid}"));
        assert_eq!(SIP_RULES[i].sid, expect_id, "rule row {i} sid");
        // msg macro name -> message text via the *_STR block
        let msgs = ground_rule_msgs(&cc);
        let expect_msg = msgs
            .iter()
            .find(|(n, _)| *n == *msg)
            .map(|(_, m)| m.clone())
            .unwrap_or_else(|| panic!("unmapped msg {msg}"));
        assert_eq!(SIP_RULES[i].msg.unwrap(), expect_msg, "rule row {i} msg");
    }
    assert_eq!(SIP_RULES[26].sid, 0);
    assert!(SIP_RULES[26].msg.is_none());
}

/// Re-parse the ground `sip_pegs[]` table (cc :153-:198).
fn ground_pegs(cc: &str) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    let mut inside = false;
    for line in cc.lines() {
        let t = line.trim();
        if t.starts_with("static const PegInfo sip_pegs[]") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if t.starts_with("};") {
            break;
        }
        if t.starts_with("//") || t.is_empty() || t == "{" {
            continue;
        }
        // e.g. { CountType::SUM, "packets", "total packets" },
        if let Some(rest) = t.strip_prefix('{') {
            let parts: Vec<&str> = rest.split(',').collect();
            let ctype = parts[0].trim().to_string();
            let name = parts[1].trim().trim_matches('"').to_string();
            let help = parts
                .get(2)
                .map(|s| s.trim().trim_end_matches("}").trim().trim_matches('"').trim().to_string())
                .unwrap_or_default();
            rows.push((ctype, name, help));
        }
    }
    rows
}

#[test]
fn pegs_shape_matches_ground() {
    let cc = ground_file(GROUND_CC());
    let rows = ground_pegs(&cc);
    // 38 real rows + END terminator = 39
    assert_eq!(rows.len(), 39);
    assert_eq!(rows[38].0, "CountType::END");
    use snort3::service_inspectors::sip::sip_module_impls::*;
    use snort3::framework::counts::CountType;
    for (i, (ctype, name, help)) in rows.iter().enumerate() {
        let expect_ct = match ctype.as_str() {
            "CountType::SUM" => CountType::Sum,
            "CountType::NOW" => CountType::Now,
            "CountType::MAX" => CountType::Max,
            "CountType::END" => CountType::End,
            other => panic!("unknown ground peg type {other}"),
        };
        assert_eq!(SIP_PEGS[i].peg_type, expect_ct, "peg {i} type");
        if expect_ct != CountType::End {
            assert_eq!(SIP_PEGS[i].name, name, "peg {i} name");
            assert_eq!(SIP_PEGS[i].help, help, "peg {i} help");
        }
    }
}

#[test]
fn sip_proto_conf_struct_matches_ground() {
    let cfg = ground_file(GROUND_CFG());
    // sip_config.h :96-:118 — count the struct members
    let mut inside = false;
    let mut members = Vec::new();
    for line in cfg.lines() {
        let t = line.trim();
        if t == "struct SIP_PROTO_CONF" {
            inside = true;
            continue;
        }
        if inside {
            if t.starts_with("}") {
                break;
            }
            // member lines like "uint32_t maxNumDialogsInSession;"
            if t.contains(';') && !t.starts_with("//") {
                // strip trailing // comment first
                let code = t.split("//").next().unwrap().trim();
                let name = code.split_whitespace().last().unwrap().trim_end_matches(';');
                members.push(name.to_string());
            }
        }
    }
    // ground SIP_PROTO_CONF (sip_config.h :96-:118): 18 declared members;
    // `SIPMethodlist methods` (:100) has no Rust seat (linked-list type,
    // deferred) -> 17 landed.
    assert_eq!(members.len(), 18, "ground SIP_PROTO_CONF members: {members:?}");
    assert!(members.contains(&"methods".to_string()), "ground has the deferred methods member");
    use snort3::service_inspectors::sip::sip_module_impls::SipProtoConf;
    let c = SipProtoConf::default();
    // spot-check defaults against the ground struct init posture (all zero/false)
    assert_eq!(c.max_num_dialogs_in_session, 0);
    assert_eq!(c.methods_config, 0);
    assert_eq!(c.max_uri_len, 0);
    assert!(!c.ignore_channel);
}

#[test]
fn set_timeout_division_matches_ground() {
    let cc = ground_file(GROUND_CC());
    // cc :266-:276 — the four timeout rows each divide by 1000
    let divides = cc.matches("/1000").count();
    assert!(divides >= 4, "ground timeout /1000 rows: {divides}");
    use snort3::framework::parameter::{Parameter, Type};
    use snort3::framework::value::Value;
    use snort3::service_inspectors::sip::sip_module_impls::*;
    let mut conf = SipProtoConf::default();
    let mut methods: Option<String> = None;
    for (name, raw, _expect) in [
        ("sip_timeout", 5000u64, 5u64),
        ("sip_invite_timeout", 32000, 32),
        ("sip_media_timeout", 7000, 7),
        ("sip_disconnect_timeout", 1000, 1),
    ] {
        let p = Box::leak(Box::new(Parameter {
            name: Some(name),
            ptype: Type::PtInt,
            deflt: None,
        }));
        let mut v = Value::from_u64(raw);
        v.set_param(p);
        assert!(sip_module_set(&mut conf, &mut methods, &v));
    }
    assert_eq!(conf.sip_timeout, 5);
    assert_eq!(conf.sip_invite_timeout, 32);
    assert_eq!(conf.sip_media_timeout, 7);
    assert_eq!(conf.sip_disconnect_timeout, 1);
}

#[test]
fn begin_get_data_end_posture_matches_ground() {
    use snort3::service_inspectors::sip::sip_module_impls::*;
    // cc :288-:297 begin: assert !conf; allocate; cc :299-:310 end: deref conf
    let mut conf: Option<SipProtoConf> = None;
    assert!(sip_module_begin(&mut conf));
    assert!(conf.is_some());
    // cc :281-:285 get_data: reinterpret + reset field to nullptr
    let handed = sip_module_get_data(&mut conf);
    assert!(handed.is_some());
    assert!(conf.is_none());
    // end() requires an existing conf in ground posture
    let conf2 = Some(SipProtoConf::default());
    assert!(sip_module_end(&conf2, &None));
}