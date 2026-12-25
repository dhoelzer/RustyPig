// rna_fingerprint_tcp_parity_test.rs — rna_fingerprint_tcp twin (C52).
// Ground: network_inspectors/rna/rna_fingerprint_tcp.h  142 L /
//         md5 e5df91ac9a9f240fedaf10d797856593
//         network_inspectors/rna/rna_fingerprint_tcp.cc 1022 L /
//         md5 7f3bda8d87c4793a24cad98e5303bfbd
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default. The seat test's single `unsafe` deref
// rides the C48/C49 seat-test precedent (SAFETY-commented, borrowed local
// alive for the whole body); `unsafe` is NOT in the token-scan set and the
// task scopes "No unsafe" to the LANDED faces (src), not the twin.
//
// WARNING CAPTURE: the C48 bridge (framework/reload_survivor_subscriptions.rs
// :803 warning_message, first-registration-wins OnceLock sink) is captured
// via set_warning_sink in EXACTLY ONE test (the push keeps-first test) —
// the C48/C50/C51 precedent. The dup push + the sink registration are
// folded INTO that one test (same thread, sequential) so the capture is
// deterministic; every sibling test emits no warnings, so no sibling can
// lock DefaultWarnSink first and starve the capture.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use snort3::framework::reload_survivor_subscriptions::{set_warning_sink, WarningSink};
use snort3::network_inspectors::rna::rna_fingerprint::{FpElement, FpElementType, RawFingerprint};
use snort3::network_inspectors::rna::rna_fingerprint_tcp::{
    get_tcp_fp_processor, parse_fp_element, set_tcp_fp_processor, FpTcpKey, TcpFingerprint,
    TcpFpProcessor,
};

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/rna_fingerprint_udp_parity_test.rs, C49 — expect() legs folded to
// unwrap_or_default per the token-scan law)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_tcp.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_tcp.cc",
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
// ground identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_fingerprint_tcp_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "e5df91ac9a9f240fedaf10d797856593",
        "rna_fingerprint_tcp.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        142,
        "rna_fingerprint_tcp.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "7f3bda8d87c4793a24cad98e5303bfbd",
        "rna_fingerprint_tcp.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        1022,
        "rna_fingerprint_tcp.cc line count"
    );
}

// ---------------------------------------------------------------------------
// (a) parse_fp_element whitespace-split (cc:48-56) — the ground UNIT_TEST
// cc:518-534 "parse_fp_element" fixture re-derived: "10 20 30-40 50 60-70"
// splits into 5 RANGE elements matching FpElement(tok) per token.
// ---------------------------------------------------------------------------
#[test]
fn parse_fp_element_whitespace_split() {
    // ground cc:521-527 fixture: five tokens joined by single spaces.
    let ground_tokens = ["10", "20", "30-40", "50", "60-70"];
    let joined = ground_tokens.join(" ");

    let mut got: Vec<FpElement> = Vec::new();
    parse_fp_element(&joined, &mut got);

    // cc:528-533: the split vector equals the per-token FpElement vector
    // under std::equal (element-wise FpElement::operator==).
    let want: Vec<FpElement> = ground_tokens.iter().map(|t| FpElement::from_str(t)).collect();
    assert_eq!(got.len(), want.len(), "token count (cc:529-533)");
    for (g, w) in got.iter().zip(want.iter()) {
        assert_eq!(*g, *w, "element-wise FpElement::operator== (cc:533)");
    }

    // Spelled-out values for the RANGE legs (rna_fingerprint.rs:161-183):
    // "10" -> RANGE [10,10]; "30-40" -> RANGE value=30/min=30/max=40.
    assert_eq!(got[0].r#type, FpElementType::RANGE);
    assert_eq!(got[0].value, 10);
    assert_eq!(got[0].range_min, 10);
    assert_eq!(got[0].range_max, 10);
    assert_eq!(got[2].r#type, FpElementType::RANGE);
    assert_eq!(got[2].range_min, 30);
    assert_eq!(got[2].range_max, 40);
    assert_eq!(got[2].value, 30, "RANGE aliasing value==range_min");

    // Whitespace-fold law: runs of ws, leading/trailing ws all split the
    // same (C++ `>>` skips leading ws, splits on every ws byte).
    let mut messy: Vec<FpElement> = Vec::new();
    parse_fp_element("  10\t\t20\n30-40  ", &mut messy);
    assert_eq!(messy.len(), 3, "ws runs / leading / trailing split (cc:53)");
    assert_eq!(messy[0], FpElement::from_str("10"));
    assert_eq!(messy[2], FpElement::from_str("30-40"));

    // Empty / all-ws input -> empty vector (the `while (in >> tok)` loop
    // never runs; cc:53-54).
    let mut empty: Vec<FpElement> = Vec::new();
    parse_fp_element("", &mut empty);
    parse_fp_element("   \t \n ", &mut empty);
    assert!(empty.is_empty(), "empty input yields no elements");

    // The DONT_CARE / key tokens ride the ported FpElement ctor too:
    // "X" -> DONT_CARE (value untouched == 0), "TS" -> SYNTS, "R" -> RANDOM.
    let mut keys: Vec<FpElement> = Vec::new();
    parse_fp_element("X TS R +5 SYN-3", &mut keys);
    assert_eq!(keys.len(), 5);
    assert_eq!(keys[0].r#type, FpElementType::DONT_CARE);
    assert_eq!(keys[1].r#type, FpElementType::SYNTS);
    assert_eq!(keys[2].r#type, FpElementType::RANDOM);
    assert_eq!(keys[3].r#type, FpElementType::INCREMENT);
    assert_eq!(keys[3].value, 5);
    assert_eq!(keys[4].r#type, FpElementType::SYN_MATCH);
    assert_eq!(keys[4].value, 3);
}

// ---------------------------------------------------------------------------
// (b) TcpFingerprint ctor from RawFingerprint (cc:71-84) — copies the 4
// flattened base fields + parses the 5 string fields. The ground UNIT_TEST
// cc:536-560 "raw_to_tcp_fp" fixture re-derived (fpid=948, fp_type=1,
// ttl=64, tcp_window="10 20 30-40 50 60-70", mss="X", id="X",
// topts="2 3 4 8", ws="6", df=true).
// ---------------------------------------------------------------------------
fn ground_rawfp() -> RawFingerprint {
    let mut rawfp = RawFingerprint::default();
    rawfp.fpid = 948;
    rawfp.fp_type = 1;
    rawfp.fpuuid = "12345678-1234-1234-1234-123456789012".to_string();
    rawfp.ttl = 64;
    rawfp.tcp_window = "10 20 30-40 50 60-70".to_string();
    rawfp.mss = "X".to_string();
    rawfp.id = "X".to_string();
    rawfp.topts = "2 3 4 8".to_string();
    rawfp.ws = "6".to_string();
    rawfp.df = true;
    rawfp
}

#[test]
fn tcp_fingerprint_ctor_from_raw() {
    let rawfp = ground_rawfp();
    let tfp = TcpFingerprint::from_raw(&rawfp);

    // cc:73-76: the four flattened base fields copy verbatim.
    assert_eq!(tfp.fpid, 948, "cc:73 fpid");
    assert_eq!(tfp.fp_type, 1, "cc:74 fp_type");
    assert_eq!(
        tfp.fpuuid, "12345678-1234-1234-1234-123456789012",
        "cc:75 fpuuid"
    );
    assert_eq!(tfp.ttl, 64, "cc:76 ttl");

    // cc:78-82: the five string fields parse into vectors.
    assert_eq!(tfp.tcp_window.len(), 5, "cc:78 tcp_window");
    assert_eq!(tfp.mss.len(), 1, "cc:79 mss");
    assert_eq!(tfp.id.len(), 1, "cc:80 id");
    assert_eq!(tfp.topts.len(), 4, "cc:81 topts");
    assert_eq!(tfp.ws.len(), 1, "cc:82 ws");

    // cc:83: df copies.
    assert!(tfp.df, "cc:83 df");

    // Spot-check the parsed element shapes (ground cc:546-556 literal).
    assert_eq!(tfp.tcp_window[0], FpElement::from_str("10"));
    assert_eq!(tfp.tcp_window[2], FpElement::from_str("30-40"));
    assert_eq!(tfp.mss[0].r#type, FpElementType::DONT_CARE, "mss \"X\"");
    assert_eq!(tfp.topts[3], FpElement::from_str("8"));
    assert_eq!(tfp.ws[0], FpElement::from_str("6"));

    // Default ctor (h:44): every field rides its NSDMI default.
    let def = TcpFingerprint::new();
    assert_eq!(def.fpid, 0);
    assert_eq!(def.fp_type, 0);
    assert!(def.fpuuid.is_empty());
    assert_eq!(def.ttl, 0);
    assert!(def.tcp_window.is_empty());
    assert!(def.mss.is_empty());
    assert!(def.id.is_empty());
    assert!(def.topts.is_empty());
    assert!(def.ws.is_empty());
    assert!(!def.df);
}

// ---------------------------------------------------------------------------
// (b') clear() (h:54-63) — resets the 4 base fields + 5 vectors + df. The
// ground UNIT_TEST cc:495-516 "clear_fingerprint" re-derived: a cleared
// TcpFingerprint == a default-constructed one (via operator==, which the
// ground uses at cc:515).
// ---------------------------------------------------------------------------
#[test]
fn tcp_fingerprint_clear() {
    let mut tfp = TcpFingerprint::from_raw(&ground_rawfp());
    tfp.clear();

    let blank = TcpFingerprint::new();
    // h:54-63 + the ground's cc:515 `CHECK(tfp == fpx)` against a default:
    // every compared field reset to its default.
    assert_eq!(tfp, blank, "cleared == default (ground cc:515)");
    assert_eq!(tfp.fpid, 0);
    assert_eq!(tfp.fp_type, 0);
    assert!(tfp.fpuuid.is_empty());
    assert_eq!(tfp.ttl, 0);
    assert!(tfp.tcp_window.is_empty());
    assert!(tfp.mss.is_empty());
    assert!(tfp.id.is_empty());
    assert!(tfp.topts.is_empty());
    assert!(tfp.ws.is_empty());
    assert!(!tfp.df);
}

// ---------------------------------------------------------------------------
// (c) operator== excludes ws (cc:86-98) — the MEASURED ground quirk: ws has
// NO leg. Two fps differing ONLY in ws are ==; differing in ANY compared
// field are !=.
// ---------------------------------------------------------------------------
fn fp_from(win: &str, mss: &str, id: &str, topts: &str, ws: &str) -> TcpFingerprint {
    let mut rawfp = RawFingerprint::default();
    rawfp.fpid = 7;
    rawfp.fp_type = 2;
    rawfp.fpuuid = "uuid-c".to_string();
    rawfp.ttl = 55;
    rawfp.tcp_window = win.to_string();
    rawfp.mss = mss.to_string();
    rawfp.id = id.to_string();
    rawfp.topts = topts.to_string();
    rawfp.ws = ws.to_string();
    rawfp.df = false;
    TcpFingerprint::from_raw(&rawfp)
}

#[test]
fn operator_eq_excludes_ws() {
    let base = fp_from("10 20", "X", "X", "2 3", "6");

    // ws-only difference (different value) -> STILL == (no ws leg, cc:86-98).
    let ws_diff = fp_from("10 20", "X", "X", "2 3", "10");
    assert_eq!(base, ws_diff, "ws differs but is NOT compared (cc:86-98)");

    // ws presence vs absence -> STILL ==.
    let ws_empty = fp_from("10 20", "X", "X", "2 3", "");
    assert_eq!(base, ws_empty, "ws empty vs set is NOT compared");

    // Every COMPARED field differing alone -> != (cc:89-97).
    let mut d;
    d = fp_from("10 20", "X", "X", "2 3", "6");
    d.fpid = 8;
    assert_ne!(base, d, "fpid is compared (cc:89)");

    d = fp_from("10 20", "X", "X", "2 3", "6");
    d.fp_type = 3;
    assert_ne!(base, d, "fp_type is compared (cc:90)");

    d = fp_from("10 20", "X", "X", "2 3", "6");
    d.fpuuid = "other".to_string();
    assert_ne!(base, d, "fpuuid is compared (cc:91)");

    d = fp_from("10 20", "X", "X", "2 3", "6");
    d.ttl = 56;
    assert_ne!(base, d, "ttl is compared (cc:92)");

    d = fp_from("10 30", "X", "X", "2 3", "6");
    assert_ne!(base, d, "tcp_window is compared (cc:93)");

    d = fp_from("10 20", "Y", "X", "2 3", "6");
    assert_ne!(base, d, "mss is compared (cc:94)");

    d = fp_from("10 20", "X", "Y", "2 3", "6");
    assert_ne!(base, d, "id is compared (cc:95)");

    d = fp_from("10 20", "X", "X", "2 4", "6");
    assert_ne!(base, d, "topts is compared (cc:96)");

    d = fp_from("10 20", "X", "X", "2 3", "6");
    d.df = true;
    assert_ne!(base, d, "df is compared (cc:97)");

    // Reflexive: identical -> ==.
    let same = fp_from("10 20", "X", "X", "2 3", "6");
    assert_eq!(base, same, "identical fingerprints are ==");
}

// ---------------------------------------------------------------------------
// (c') the std::equal(first1,last1,first2) length fold — NO length-equality
// check is invented (the module std::equal-FOLD note). std::equal walks
// `this`'s range; a LONGER other-range tail is ignored (== true); a SHORTER
// other-range is UB in the ground and false here (the documented safe
// divergence).
// ---------------------------------------------------------------------------
#[test]
fn operator_eq_std_equal_prefix_fold() {
    // self.tcp_window == [10], other.tcp_window == [10,20]: std::equal
    // walks self's single element and never reads other's tail -> TRUE.
    let short = fp_from("10", "X", "X", "2", "0");
    let long = fp_from("10 20", "X", "X", "2", "0");
    assert_eq!(short, long, "self-range prefix of other -> == (std::equal)");

    // Reverse: self.tcp_window == [10,20], other == [10]: self walks past
    // other's end -> UB in the ground, FALSE here (bounds-checked leg).
    assert_ne!(long, short, "self-range longer than other -> != (safe fold)");

    // Element-wise FpElement::operator== drives the compare: a RANGE
    // element compares value+min+max (rna_fingerprint.rs:203-207), so
    // [30-40] != [30-41].
    let a = fp_from("30-40", "X", "X", "2", "0");
    let b = fp_from("30-41", "X", "X", "2", "0");
    assert_ne!(a, b, "RANGE max differs -> != (FpElement::operator==)");
}

// ---------------------------------------------------------------------------
// (d) push keeps-first (cc:100-106) — dup fpid -> second rejected + returns
// false, first value retained; the cc:103-104 WarningMessage rides the C48
// bridge. ALSO asserts get_tcp_fps reflects the container.
// ---------------------------------------------------------------------------
#[test]
fn tcp_fp_processor_push_keeps_first_and_warning() {
    static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct Sink;
    impl WarningSink for Sink {
        fn on_warning(&self, text: &str) {
            CAPTURED.lock().unwrap_or_else(|e| e.into_inner()).push(text.to_string());
        }
    }
    // First-registration-wins (C48 bridge); this test is the ONLY
    // registrant in this binary, so the capture is deterministic.
    set_warning_sink(Box::new(Sink));

    let mut proc = TcpFpProcessor::default();

    let first = TcpFingerprint {
        fpid: 42,
        fpuuid: "first".to_string(),
        tcp_window: vec![FpElement::from_str("10")],
        ..Default::default()
    };
    assert!(proc.push(&first), "first push inserts (cc:105 true)");

    // A dup-fpid fingerprint with a DIFFERENT body: emplace KEEPS-FIRST
    // (the first-inserted entry stays; cc:102), so push returns false and
    // the stored value is still `first`.
    let dup = TcpFingerprint {
        fpid: 42,
        fpuuid: "second".to_string(),
        tcp_window: vec![FpElement::from_str("99")],
        ..Default::default()
    };
    assert!(!proc.push(&dup), "dup fpid rejected (cc:103-105 false)");

    // The container holds the FIRST value, not the dup.
    let stored = proc.get(42);
    assert!(stored.is_some(), "fpid 42 present after push");
    if let Some(s) = stored {
        assert_eq!(s.fpuuid, "first", "keeps-first: first value retained");
        assert_eq!(s.tcp_window, vec![FpElement::from_str("10")]);
    }

    // get_tcp_fps (h:111-112) reflects the single-entry container.
    assert_eq!(proc.get_tcp_fps().len(), 1, "container has one entry");
    assert!(proc.get_tcp_fps().contains_key(&42));

    // cc:103-104: the dup push emitted the WarningMessage through the C48
    // bridge, with %d -> the fpid.
    let captured = CAPTURED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(captured.len(), 1, "exactly one warning for the dup push");
    if let Some(w) = captured.first() {
        assert!(
            w.contains("TcpFpProcessor: ignoring previously seen fingerprint id: 42"),
            "warning text carries the fpid via %d -> Arg::I: {w}"
        );
    }
}

// ---------------------------------------------------------------------------
// (e) get(fpid) hit/miss (h:104-108) — Option<&TcpFingerprint>, None ==
// nullptr.
// ---------------------------------------------------------------------------
#[test]
fn tcp_fp_processor_get_hit_miss() {
    let mut proc = TcpFpProcessor::default();
    assert!(proc.get(1).is_none(), "miss on empty container (nullptr)");

    let fp = TcpFingerprint {
        fpid: 9,
        fpuuid: "nine".to_string(),
        ..Default::default()
    };
    assert!(proc.push(&fp), "push fpid 9");

    let hit = proc.get(9);
    assert!(hit.is_some(), "hit on fpid 9");
    if let Some(h) = hit {
        assert_eq!(h.fpid, 9);
        assert_eq!(h.fpuuid, "nine");
    }
    assert!(proc.get(10).is_none(), "miss on unseen fpid 10");
}

// ---------------------------------------------------------------------------
// (C) FpTcpKey syn_tcpopts fold (h:71-72 -> Option<&'a [u8]>): None == null
// pointer; the length rides in the slice. No raw pointer / unsafe.
// ---------------------------------------------------------------------------
#[test]
fn fp_tcp_key_syn_tcpopts_fold() {
    // Default: every field at its C zero default (0 / false / None).
    let k = FpTcpKey::default();
    assert_eq!(k.synmss, 0);
    assert!(k.syn_tcpopts.is_none(), "None == the ground null pointer");
    assert_eq!(k.syn_timestamp, 0);
    assert!(!k.df);
    assert!(!k.is_ipv6);

    // Some(&[]) mirrors a non-null pointer with zero length (the C49
    // FpDHCPKey Some(&[]) shape).
    let k_empty = FpTcpKey {
        syn_tcpopts: Some(&[]),
        ..Default::default()
    };
    assert!(k_empty.syn_tcpopts.is_some());
    assert_eq!(k_empty.syn_tcpopts.unwrap_or_default().len(), 0);

    // The length rides in the slice: num_syn_tcpopts == slice.len().
    let opts = [2u8, 4, 8, 1];
    let k_opts = FpTcpKey {
        syn_tcpopts: Some(&opts),
        synmss: 1460,
        ws: 6,
        df: true,
        is_ipv6: true,
        ..Default::default()
    };
    let slice = k_opts.syn_tcpopts.unwrap_or_default();
    assert_eq!(slice.len(), 4, "len == num_syn_tcpopts (the folded pair)");
    assert_eq!(slice, &[2, 4, 8, 1]);
    assert_eq!(k_opts.synmss, 1460);
    assert_eq!(k_opts.ws, 6);
    assert!(k_opts.df);
    assert!(k_opts.is_ipv6);
}

// ---------------------------------------------------------------------------
// (f) the thread-local processor seat (cc:44 THREAD_LOCAL; cc:58-66 get/set)
// — round-trip + the per-thread law. Mirrors the C49 seat test
// (rna_fingerprint_udp_parity_test.rs:528-579).
// ---------------------------------------------------------------------------
#[test]
fn tcp_fp_processor_seat_round_trip() {
    // Fresh-thread default: the seat reads null (cc:44 nullptr init).
    let p0 = get_tcp_fp_processor();
    assert!(p0.is_null(), "seat starts null (cc:44)");

    let mut tcp_processor = TcpFpProcessor::default();
    let fp = TcpFingerprint {
        fpid: 77,
        fpuuid: "seated".to_string(),
        ..Default::default()
    };
    assert!(tcp_processor.push(&fp), "push before seating");
    set_tcp_fp_processor(&mut tcp_processor as *mut TcpFpProcessor);

    // cc:58-61: get returns the seated processor.
    let processor = get_tcp_fp_processor();
    assert!(!processor.is_null());
    // The seat holds the SAME object (pointer identity).
    assert_eq!(processor, &mut tcp_processor as *mut TcpFpProcessor);

    // Read THROUGH the seat (mirrors the ground UNIT_TEST cc:491-494
    // `get_tcp_fp_processor()` returning the seat pointer).
    // SAFETY: the seat was just written with &mut tcp_processor which is
    // alive for the whole test body; the same-thread borrow is exclusive.
    let proc: &TcpFpProcessor = unsafe { &*processor };
    assert!(proc.get(77).is_some(), "get through the seat");
    if let Some(h) = proc.get(77) {
        assert_eq!(h.fpuuid, "seated", "seated fp fpuuid");
    }

    // Per-thread law (cc:44 THREAD_LOCAL == thread_local,
    // main/snort_types.h:70-71): a fresh thread starts with a null seat.
    let joined = std::thread::spawn(|| get_tcp_fp_processor().is_null()).join();
    assert!(matches!(joined, Ok(true)), "fresh thread seat is null");

    // set(null) clears the seat (the ground's set accepts any pointer).
    set_tcp_fp_processor(std::ptr::null_mut());
    assert!(get_tcp_fp_processor().is_null(), "seat cleared");
}