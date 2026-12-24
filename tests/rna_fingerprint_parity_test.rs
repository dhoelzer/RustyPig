//! rna_fingerprint twin — the FpElement parsing body + plain fingerprint
//! structs for the network_inspectors/rna seat.
//! Ground (READ-ONLY; re-read at unit-10 time, line citations verified):
//!   network_inspectors/rna/rna_fingerprint.h
//!     FpElementType enum h:81-90 (INVALID=-1, RANGE=1, INCREMENT..SYNTS=2..6)
//!     FpElement class h:92-117 (union { int value; struct { int min; int
//!       max; } range; } d — value and range.min ALIAS at offset 0)
//!     UserAgentInfoType h:121-127; RawFingerprint h:129-179 (fields + clear())
//!     macros h:30-33 (FP_SYN_KEY "SYN", FP_RANDOM_KEY "R",
//!       FP_DONT_CARE_KEY "X", FP_SYN_TS_KEY "TS"); MAXIMUM_FP_HOPS h:35
//!   network_inspectors/rna/rna_fingerprint.cc
//!     production body cc:36-138 (ctor cc:37-40, operator== cc:49-70,
//!       parse_value cc:72-138); cc:140-195 is `#ifdef UNIT_TEST` catch2
//!       TEST_CASE — NOT production; its expectations re-derive below
//!       as behavioral pins (per unit-10 brief §2). FORBIDDEN to port
//!       FpFingerprint (h:40-79, C++ subclasses Dhcp/Tcp/Ua) — the
//!       landing keeps a documented-deferred comment seat instead.
//!
//! Per the unit-10 brief §0: NO byte/md5 identity pin rides on
//! rna_fingerprint.rs — growing the file must break no landing pin.
//! The twin is pure parsing + struct fields: entirely safe code, no
//! union type-punning.

use snort3::network_inspectors::rna::rna_fingerprint::{
    FpElement, FpElementType, RawFingerprint, UserAgentInfoType, FP_DONT_CARE_KEY, FP_RANDOM_KEY,
    FP_SYN_KEY, FP_SYN_TS_KEY,
};

// ---------------------------------------------------------------------
// Ground cc:147-153 "RANGE, single value" — "10" -> RANGE with
// min=max=10. ALIASING (§0): the ground union's `d.value` and
// `d.range.min` share offset 0, so the C write `d.range.min = 10`
// leaves d.value == 10 as well; the port mirrors this by setting
// value = range_min in the RANGE branch. (The catch2 literal
// `fpe.d.value = 0` at cc:150 is DEAD — overwritten by the min write
// at the same offset; not copied.)
// ---------------------------------------------------------------------
#[test]
fn parse_range_single() {
    let e = FpElement::from_str("10");
    assert_eq!(e.r#type, FpElementType::RANGE);
    assert_eq!(e.value, 10, "aliasing: d.value == d.range.min at offset 0");
    assert_eq!(e.range_min, 10);
    assert_eq!(e.range_max, 10);
}

// ---------------------------------------------------------------------
// Ground cc:155-161 "RANGE, range" — "1-20" -> RANGE with min=1,
// max=20, and (aliasing) value == min == 1.
// ---------------------------------------------------------------------
#[test]
fn parse_range() {
    let e = FpElement::from_str("1-20");
    assert_eq!(e.r#type, FpElementType::RANGE);
    assert_eq!(e.value, 1, "aliasing: value == range_min");
    assert_eq!(e.range_min, 1);
    assert_eq!(e.range_max, 20);
}

// ---------------------------------------------------------------------
// Ground cc:163-167 "INCREMENT" — "+20" -> INCREMENT, value = 20.
// ---------------------------------------------------------------------
#[test]
fn parse_increment() {
    let e = FpElement::from_str("+20");
    assert_eq!(e.r#type, FpElementType::INCREMENT);
    assert_eq!(e.value, 20);
}

// ---------------------------------------------------------------------
// Ground cc:169-173 "SYN_MATCH, key only" — "SYN" -> SYN_MATCH with
// value = 0 (cc:93-97: next char != '-' -> value = 0).
// ---------------------------------------------------------------------
#[test]
fn parse_syn_key_only() {
    let e = FpElement::from_str(FP_SYN_KEY);
    assert_eq!(e.r#type, FpElementType::SYN_MATCH);
    assert_eq!(e.value, 0);
}

// ---------------------------------------------------------------------
// Ground cc:175-179 "SYN_MATCH, key and value" — "SYN-20" ->
// SYN_MATCH with value = 20 (cc:98-99).
// ---------------------------------------------------------------------
#[test]
fn parse_syn_key_value() {
    let e = FpElement::from_str(&format!("{}-20", FP_SYN_KEY));
    assert_eq!(e.r#type, FpElementType::SYN_MATCH);
    assert_eq!(e.value, 20);
}

// ---------------------------------------------------------------------
// Ground cc:181-184 RANDOM — "R" -> RANDOM (value untouched; on a
// fresh from_str element the union bytes stay 0).
// ---------------------------------------------------------------------
#[test]
fn parse_random() {
    let e = FpElement::from_str(FP_RANDOM_KEY);
    assert_eq!(e.r#type, FpElementType::RANDOM);
}

// ---------------------------------------------------------------------
// Ground cc:186-189 DONT_CARE — "X" -> DONT_CARE.
// ---------------------------------------------------------------------
#[test]
fn parse_dont_care() {
    let e = FpElement::from_str(FP_DONT_CARE_KEY);
    assert_eq!(e.r#type, FpElementType::DONT_CARE);
}

// ---------------------------------------------------------------------
// Ground cc:191-194 SYNTS — "TS" -> SYNTS.
// ---------------------------------------------------------------------
#[test]
fn parse_synts() {
    let e = FpElement::from_str(FP_SYN_TS_KEY);
    assert_eq!(e.r#type, FpElementType::SYNTS);
}

// ---------------------------------------------------------------------
// Ground operator== cc:49-70 — the equality matrix:
//   * false when the types differ;
//   * RANGE compares value AND min AND max;
//   * SYN_MATCH / INCREMENT compare value only;
//   * every other same-type pair is true regardless of value
//     (the catch2 RANDOM/DONT_CARE/SYNTS legs set d.value = 20 on one
//     side and 0 on the other and still CHECK equal, cc:181-194).
// The catch2 structure (a manually built `fpe` compared against
// `fpe_test = "<key>"`) rides as (manual, parsed) pairs.
// ---------------------------------------------------------------------
#[test]
fn eq_operator() {
    // RANGE equal: manual {value:10,min:10,max:10} == parse "10"
    // (the cc:147-153 leg, aliasing included).
    let manual_range_10 = FpElement {
        r#type: FpElementType::RANGE,
        value: 10,
        range_min: 10,
        range_max: 10,
    };
    assert_eq!(manual_range_10, FpElement::from_str("10"));

    // RANGE equal with a real range: manual {1,1,20} == parse "1-20".
    let manual_range = FpElement {
        r#type: FpElementType::RANGE,
        value: 1,
        range_min: 1,
        range_max: 20,
    };
    assert_eq!(manual_range, FpElement::from_str("1-20"));

    // RANGE inequality on any of the three legs (cc:57-60 compares
    // value AND min AND max — not just min/max).
    let mut range_diff_max = manual_range;
    range_diff_max.range_max = 21;
    assert_ne!(manual_range, range_diff_max, "RANGE max leg differs");

    // diff type -> false (cc:52-53)
    assert_ne!(
        FpElement::from_str("10"),
        FpElement::from_str("+10"),
        "RANGE vs INCREMENT"
    );

    // SYN_MATCH: value-equal legs compare equal, value-differing
    // legs compare false (cc:62-64) — mirrors the cc:169-179 legs.
    let syn_key = FpElement {
        r#type: FpElementType::SYN_MATCH,
        value: 0,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(syn_key, FpElement::from_str(FP_SYN_KEY));
    let syn_20 = FpElement {
        r#type: FpElementType::SYN_MATCH,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(syn_20, FpElement::from_str("SYN-20"));
    assert_ne!(syn_key, syn_20, "SYN_MATCH value differs");

    // INCREMENT: value-equal (cc:62-64).
    let inc = FpElement {
        r#type: FpElementType::INCREMENT,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(inc, FpElement::from_str("+20"));

    // RANDOM: same type -> true REGARDLESS of value (cc:66-69
    // default -> true) — mirrors the catch2 cc:181-184 leg where one
    // side carries d.value = 20 and the parsed side 0.
    let random_20 = FpElement {
        r#type: FpElementType::RANDOM,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(random_20, FpElement::from_str(FP_RANDOM_KEY));

    // DONT_CARE / SYNTS: same-type default-true (cc:186-194).
    let dont_care_20 = FpElement {
        r#type: FpElementType::DONT_CARE,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(dont_care_20, FpElement::from_str(FP_DONT_CARE_KEY));
    let synts_20 = FpElement {
        r#type: FpElementType::SYNTS,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(synts_20, FpElement::from_str(FP_SYN_TS_KEY));
}

// ---------------------------------------------------------------------
// RawFingerprint h:133-155 defaults + h:157-178 clear(): every field
// starts at its NSDMI default and clear() restores exactly that.
// ---------------------------------------------------------------------
#[test]
fn raw_fingerprint_clear_defaults() {
    let d = RawFingerprint::default();
    assert_eq!(d.fpid, 0);
    assert_eq!(d.fp_type, 0);
    assert_eq!(d.fpuuid, "");
    assert_eq!(d.ttl, 0);
    assert_eq!(d.tcp_window, "");
    assert_eq!(d.mss, "");
    assert_eq!(d.id, "");
    assert_eq!(d.topts, "");
    assert_eq!(d.ws, "");
    assert!(!d.df);
    assert_eq!(d.ua_type, UserAgentInfoType::OS_INFO);
    assert!(d.user_agent.is_empty());
    assert_eq!(d.host_name, "");
    assert_eq!(d.device, "");
    assert_eq!(d.dhcp55, "");
    assert_eq!(d.dhcp60, "");
    assert_eq!(d.smb_major, 0);
    assert_eq!(d.smb_minor, 0);
    assert_eq!(d.smb_flags, 0);

    // new() rides the same defaults as default()
    let n = RawFingerprint::new();
    assert_eq!(n, d, "new() == default()");

    // dirty every field, then clear() must restore all of them
    let mut dirty = RawFingerprint::new();
    dirty.fpid = 7;
    dirty.fp_type = 3;
    dirty.fpuuid = "uuid".to_string();
    dirty.ttl = 64;
    dirty.tcp_window = "65535".to_string();
    dirty.mss = "1460".to_string();
    dirty.id = "id".to_string();
    dirty.topts = "topts".to_string();
    dirty.ws = "ws".to_string();
    dirty.df = true;
    dirty.ua_type = UserAgentInfoType::DEVICE_INFO;
    dirty.user_agent.push("Mozilla".to_string());
    dirty.host_name = "host".to_string();
    dirty.device = "device".to_string();
    dirty.dhcp55 = "dhcp55".to_string();
    dirty.dhcp60 = "dhcp60".to_string();
    dirty.smb_major = 1;
    dirty.smb_minor = 2;
    dirty.smb_flags = 0xF;
    dirty.clear();
    assert_eq!(dirty, d, "clear() restores every NSDMI default");
}

// ---------------------------------------------------------------------
// UserAgentInfoType h:121-127 — the 4 variants exist and are
// distinct (implicit C values 0..3).
// ---------------------------------------------------------------------
#[test]
fn user_agent_info_type_variants() {
    let variants = [
        UserAgentInfoType::OS_INFO,
        UserAgentInfoType::DEVICE_INFO,
        UserAgentInfoType::JAIL_BROKEN_INFO,
        UserAgentInfoType::JAIL_BROKEN_HOST,
    ];
    for (i, a) in variants.iter().enumerate() {
        for (j, b) in variants.iter().enumerate() {
            assert_eq!(a == b, i == j, "variant {i} vs {j} distinctness");
        }
    }
    // OS_INFO is the RawFingerprint default (h:145)
    assert_eq!(RawFingerprint::default().ua_type, UserAgentInfoType::OS_INFO);
}