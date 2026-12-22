//! Parity twin for snort3 `helpers/discovery_filter.{h,cc}` (U88-item-1:
//! the data/list layer of `DiscoveryFilter`).
//!
//! Scope: the ground TEST_CASEs (cc :402-:629) are ALL Packet-driven
//! (`snort::Packet`, DAQ pkthdr, flow, ip_api walks) — the Packet type is
//! out of scope for this item (production deviation (d)). Per the
//! TWIN-FROM-GROUND law this twin instead:
//!
//!   (1) pins ground identity (md5 + byte counts + line counts, re-measured
//!       mechanically at runtime);
//!   (2) re-parses the ground text mechanically and asserts the landed Rust
//!       faces carry every enum discriminant, flag constant, the
//!       `proto_port_key` shift/or expression (replayed, not hand-computed),
//!       both named_ip concatenation orders (replayed verbatim), and the
//!       array bounds DF_MAX / NUM_DIRECTIONS;
//!   (3) replays `proto_port_key` against ground-expression-derived vectors;
//!   (4) round-trips `add_ip`/`get_list` and `add_ip_port`/`get_port_list`
//!       through the landed Vartable, asserting the var names the ground
//!       concatenation would produce;
//!   (5) pins `exclude_empty` semantics (cc :353-:363) including a manually
//!       seeded empty-head var;
//!   (6) pins the production landing identity (FINALIZED LAST — house
//!       chicken-and-egg law).
//!
//! Out-of-scope follow-ups noted here per the task brief:
//!   - the ctor config-file parsing leg (cc :44-:200);
//!   - the Packet-walk faces is_app_monitored/is_host_monitored/
//!     is_user_monitored/is_monitored/is_port_excluded (cc :202-:333);
//!   - the `UNIT_TEST` friend `is_port_excluded_test` (cc :395-:400, h
//!     :79-:81) — the ground TEST_CASEs that drive it are Packet-driven and
//!     land with the Packet-walk follow-up item.
//!
//! Ground resolution: `CARGO_MANIFEST_DIR + "/../snort3-src"` per the house
//! law 4 pattern (challenge_response_auth_parity_test.rs:117-123); from the
//! worktree it resolves through the `/opt/data/wt/snort3-src` symlink, from
//! the main checkout directly.

use snort3::helpers::discovery_filter::{
    DiscoveryFilter, Direction, FilterType, FlowCheckDirection, IntfType, DF_ANY_INTF,
    DF_APP_CHECKED, DF_APP_MONITORED, DF_HOST_CHECKED, DF_HOST_MONITORED, DF_MAX, DF_USER_CHECKED,
    DF_USER_MONITORED, NUM_DIRECTIONS,
};
use snort3::sfip::sf_ipvar::SfIpVar;
use snort3::sfip::sf_vartable::Vartable;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house std-only MD5 (sigsafe_parity_test.rs:75-131 template — the crate
// exposes only Md5Ctx, so every twin carries its own block)
// ---------------------------------------------------------------------------
fn md5_hex(input: &[u8]) -> String {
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
            let f2 = f.wrapping_add(a).wrapping_add(kk[i]).wrapping_add(m[g]);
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

// ---------------------------------------------------------------------------
// ground resolution (house law 4 + the challenge_response_auth precedent)
// ---------------------------------------------------------------------------
fn ground_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../snort3-src/src/helpers")
}

fn ground_read(name: &str) -> Vec<u8> {
    let p = ground_dir().join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn ground_text(name: &str) -> String {
    String::from_utf8(ground_read(name)).expect("ground is UTF-8")
}

fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

// ===========================================================================
// (1) ground identity — the pair under test, md5/size/line-count pinned
// ===========================================================================

#[test]
fn ground_header_identity() {
    let bytes = ground_read("discovery_filter.h");
    // 84 L / 3412 B / md5 6d0c2540febf8e420a8ea879a9f7903d
    assert_eq!(bytes.len(), 3412, ".h byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "6d0c2540febf8e420a8ea879a9f7903d",
        ".h md5 drifted — re-measure and re-pin"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(text.lines().count(), 84, ".h line count drifted");
}

#[test]
fn ground_cc_identity() {
    let bytes = ground_read("discovery_filter.cc");
    // 631 L / 20713 B / md5 a0ca049d58bc3c03524bd5f745f130f5
    assert_eq!(bytes.len(), 20713, ".cc byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "a0ca049d58bc3c03524bd5f745f130f5",
        ".cc md5 drifted — re-measure and re-pin"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(text.lines().count(), 631, ".cc line count drifted");
}

// ===========================================================================
// (2) ground fidelity — mechanical re-parse of the ground text (the
//     TWIN-FROM-GROUND law: expected faces are re-parsed, never hand-written)
// ===========================================================================

/// Parse `enum NAME { A, B, ... };` into (name, [(entry, value), ...]) where
/// value honours explicit `= N` and successive implicit increments (the C
/// rule). Only the first declaration on a line is considered.
fn parse_enum(text: &str, name: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(&format!("enum {name} ")) else {
            continue;
        };
        let Some(inner) = rest.split('{').nth(1) else { continue };
        let Some(body) = inner.split('}').next() else { continue };
        let mut next = 0i64;
        for entry in body.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (entry_name, value) = match entry.split_once('=') {
                Some((n, v)) => (n.trim(), v.trim().parse::<i64>().expect("int literal")),
                None => (entry, next),
            };
            out.push((entry_name.to_string(), value));
            next = value + 1;
        }
        break;
    }
    out
}

#[test]
fn ground_enum_filter_type() {
    let h = ground_text("discovery_filter.h");
    // h :30 — `enum FilterType { DF_APP, DF_HOST, DF_USER, DF_MAX };`
    let parsed = parse_enum(&h, "FilterType");
    let expected = [
        ("DF_APP".to_string(), FilterType::App as i64),
        ("DF_HOST".to_string(), FilterType::Host as i64),
        ("DF_USER".to_string(), FilterType::User as i64),
        ("DF_MAX".to_string(), FilterType::Max as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :30 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :30 entry name");
        assert_eq!(got.1, want.1, "h :30 discriminant for {}", want.0);
    }
}

#[test]
fn ground_enum_flow_check_direction() {
    let h = ground_text("discovery_filter.h");
    // h :31 — `enum FlowCheckDirection { DF_NONE, DF_CLIENT, DF_SERVER };`
    let parsed = parse_enum(&h, "FlowCheckDirection");
    let expected = [
        ("DF_NONE".to_string(), FlowCheckDirection::None as i64),
        ("DF_CLIENT".to_string(), FlowCheckDirection::Client as i64),
        ("DF_SERVER".to_string(), FlowCheckDirection::Server as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :31 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :31 entry name");
        assert_eq!(got.1, want.1, "h :31 discriminant for {}", want.0);
    }
}

#[test]
fn ground_enum_direction_private() {
    let h = ground_text("discovery_filter.h");
    let ls = lines(&h);
    // h :49 `private:` ... h :51 `enum Direction { CLIENT, SERVER, NUM_DIRECTIONS };`
    let priv_line = ls.iter().position(|l| l.trim() == "private:").expect("h :49 private:");
    let dir_idx = ls
        .iter()
        .position(|l| l.trim().starts_with("enum Direction "))
        .expect("h :51 enum Direction");
    assert!(dir_idx > priv_line, "ground Direction is declared under private:");
    let parsed = parse_enum(&h, "Direction");
    let expected = [
        ("CLIENT".to_string(), Direction::Client as i64),
        ("SERVER".to_string(), Direction::Server as i64),
        ("NUM_DIRECTIONS".to_string(), Direction::NumDirections as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :51 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :51 entry name");
        assert_eq!(got.1, want.1, "h :51 discriminant for {}", want.0);
    }
}

#[test]
fn ground_df_any_intf() {
    let h = ground_text("discovery_filter.h");
    // h :33-:34 — `typedef int32_t IntfType;` / `#define DF_ANY_INTF INT32_MAX`
    assert!(h.contains("typedef int32_t IntfType;"), "h :33 typedef");
    assert!(h.contains("#define DF_ANY_INTF INT32_MAX"), "h :34 define");
    assert_eq!(DF_ANY_INTF, i32::MAX as IntfType, "DF_ANY_INTF == INT32_MAX");
    // and the landed constant IS i32::MAX (same face, re-asserted)
    assert_eq!(i32::MAX, 2147483647);
}

#[test]
fn ground_flag_constants() {
    let cc = ground_text("discovery_filter.cc");
    // cc :43-:48 — the six #defines, re-parsed line by line
    let want: [(&str, u8); 6] = [
        ("DF_APP_CHECKED", DF_APP_CHECKED),
        ("DF_APP_MONITORED", DF_APP_MONITORED),
        ("DF_HOST_CHECKED", DF_HOST_CHECKED),
        ("DF_HOST_MONITORED", DF_HOST_MONITORED),
        ("DF_USER_CHECKED", DF_USER_CHECKED),
        ("DF_USER_MONITORED", DF_USER_MONITORED),
    ];
    for (name, landed) in want {
        let found = cc
            .lines()
            .find(|l| l.trim().starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("cc missing #define {name}"));
        let value = u8::from_str_radix(
            found.split_whitespace().last().expect("value").trim_start_matches("0x"),
            16,
        )
        .unwrap_or_else(|e| panic!("parse {name} value: {e}"));
        assert_eq!(landed, value, "{name} value drifted from ground");
    }
}

#[test]
fn ground_proto_port_key_expression() {
    let h = ground_text("discovery_filter.h");
    // h :65-:68 — the body `return (proto << 16) | port;`
    let body = h
        .lines()
        .find(|l| l.trim().contains("<< 16") && l.trim().contains("port"))
        .expect("h :67 proto_port_key body");
    let body = body.trim();
    assert!(body.starts_with("return"), "h :67 shape");
    assert!(body.contains("(proto << 16) | port"), "h :67 exact expression");
    // Replay the ground expression in Rust over a vector of pairs and pin
    // the landed face against the replay (never hand-computed).
    let vectors: [(u16, u16); 8] = [
        (6, 80),
        (17, 53),
        (6, 443),
        (17, 5353),
        (1, 0),
        (0, 0),
        (255, 65535),
        (132, 1234),
    ];
    for (proto, port) in vectors {
        let replayed = ((proto as u32) << 16) | (port as u32); // the ground expression
        assert_eq!(
            DiscoveryFilter::proto_port_key(proto, port),
            replayed,
            "proto_port_key({proto},{port}) != ground replay"
        );
    }
    // spot-pins against the replay of (6,80) and (17,53) (the brief's examples)
    assert_eq!(DiscoveryFilter::proto_port_key(6, 80), ((6u32) << 16) | 80u32);
    assert_eq!(DiscoveryFilter::proto_port_key(17, 53), ((17u32) << 16) | 53u32);
}

#[test]
fn ground_named_ip_concatenation_add_ip() {
    let cc = ground_text("discovery_filter.cc");
    let ls = lines(&cc);
    // cc :342-:346 — the four-piece build, in order:
    //   named_ip = to_string((int)type);  named_ip += "_";
    //   named_ip += to_string(intf);      named_ip += " ";
    //   named_ip += ip;
    let idx = ls
        .iter()
        .position(|l| l.contains("string named_ip = to_string((int)type);"))
        .expect("cc :342 named_ip build");
    assert!(ls[idx + 1].contains("named_ip += \"_\";"), "cc :343");
    assert!(ls[idx + 2].contains("named_ip += to_string(intf);"), "cc :344");
    assert!(ls[idx + 3].contains("named_ip += \" \";"), "cc :345");
    assert!(ls[idx + 4].contains("named_ip += ip;"), "cc :346");
    // Replay the ground concatenation for (FilterType::App, DF_ANY_INTF) and
    // pin the landed add_ip's stored var name against it. The var NAME the
    // table stores is the token before the first space (sfvar_alloc, landed
    // sf_ipvar.rs:634-:651): "0_2147483647 1.1.1.0/24" -> "0_2147483647".
    let replayed_name = format!("{}_{}", FilterType::App as i32, DF_ANY_INTF);
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip(FilterType::App, DF_ANY_INTF, "1.1.1.0/24");
    let var = df.get_list(FilterType::App, DF_ANY_INTF, false).expect("list");
    assert_eq!(var.name.as_deref(), Some(replayed_name.as_str()));
}

#[test]
fn ground_named_ip_concatenation_add_ip_port() {
    let cc = ground_text("discovery_filter.cc");
    let ls = lines(&cc);
    // cc :375-:381 — the five-piece build, in order:
    //   named_ip = to_string(dir);        named_ip += "_";
    //   named_ip += to_string(proto);     named_ip += "_";
    //   named_ip += to_string(port);      named_ip += " ";
    //   named_ip += ip;
    let idx = ls
        .iter()
        .position(|l| l.contains("string named_ip = to_string(dir);"))
        .expect("cc :375 named_ip build");
    assert!(ls[idx + 1].contains("named_ip += \"_\";"), "cc :376");
    assert!(ls[idx + 2].contains("named_ip += to_string(proto);"), "cc :377");
    assert!(ls[idx + 3].contains("named_ip += \"_\";"), "cc :378");
    assert!(ls[idx + 4].contains("named_ip += to_string(port);"), "cc :379");
    assert!(ls[idx + 5].contains("named_ip += \" \";"), "cc :380");
    assert!(ls[idx + 6].contains("named_ip += ip;"), "cc :381");
    // Replay for (Direction::Server, 6, 80): name token "1_6_80".
    let replayed_name = format!("{}_{}_{}", Direction::Server as i32, 6u16, 80u16);
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.2");
    let key = DiscoveryFilter::proto_port_key(6, 80);
    let var = df.get_port_list(Direction::Server, key).expect("port list");
    assert_eq!(var.name.as_deref(), Some(replayed_name.as_str()));
}

#[test]
fn ground_array_bounds_and_members() {
    let h = ground_text("discovery_filter.h");
    // h :72 — `std::unordered_map<IntfType, sfip_var_t*> intf_ip_list[DF_MAX];`
    assert!(
        h.contains("intf_ip_list[DF_MAX]"),
        "h :72 intf_ip_list[DF_MAX] member"
    );
    // h :77 — `std::unordered_map<uint32_t, sfip_var_t*> port_ip_list[NUM_DIRECTIONS];`
    assert!(
        h.contains("port_ip_list[NUM_DIRECTIONS]"),
        "h :77 port_ip_list[NUM_DIRECTIONS] member"
    );
    // h :73 — `vartable_t* vartable = nullptr;`
    assert!(h.contains("vartable_t* vartable = nullptr;"), "h :73 vartable member");
    // The landed array lengths equal the ground bounds (re-parsed above):
    // DF_MAX == the DF_MAX discriminant, NUM_DIRECTIONS == NUM_DIRECTIONS.
    assert_eq!(DF_MAX, FilterType::Max as usize, "DF_MAX bound");
    assert_eq!(NUM_DIRECTIONS, Direction::NumDirections as usize, "NUM_DIRECTIONS bound");
    let df = DiscoveryFilter::default();
    assert_eq!(df.intf_ip_list.len(), DF_MAX, "landed intf_ip_list length");
    assert_eq!(df.port_ip_list.len(), NUM_DIRECTIONS, "landed port_ip_list length");
}

// ===========================================================================
// (3) proto_port_key vectors — the ground expression replayed, per the brief
// ===========================================================================

#[test]
fn proto_port_key_vectors() {
    // Vectors derived from the ground expression `(proto << 16) | port`
    // (h :67) replayed above in ground_proto_port_key_expression; pinned
    // here as explicit expectations of the replay:
    assert_eq!(DiscoveryFilter::proto_port_key(6, 80), 0x0006_0050);
    assert_eq!(DiscoveryFilter::proto_port_key(17, 53), 0x0011_0035);
    assert_eq!(DiscoveryFilter::proto_port_key(255, 65535), 0x00FF_FFFF);
    assert_eq!(DiscoveryFilter::proto_port_key(6, 443), 0x0006_01BB);
    assert_eq!(DiscoveryFilter::proto_port_key(0, 0), 0x0000_0000);
    // The C promotes to int before shifting; the Rust u32 widening yields
    // identical bits (documented in the production proto_port_key doc).
    assert_eq!(
        DiscoveryFilter::proto_port_key(0xFFFF, 0xFFFF),
        0xFFFF_FFFF
    );
}

// ===========================================================================
// (4) round-trips through the landed Vartable
// ===========================================================================

#[test]
fn add_ip_get_list_roundtrip() {
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    // cc :335-:351 first add: no list yet -> named_ip build + emplace
    df.add_ip(FilterType::Host, 2, "1.1.1.0/24");
    let var = df.get_list(FilterType::Host, 2, false).expect("host list");
    assert_eq!(var.head.len(), 1, "one node parsed");
    // cc :337-:339 second add: list exists -> add_to_var into the same var
    df.add_ip(FilterType::Host, 2, "2.2.2.0/24");
    let var = df.get_list(FilterType::Host, 2, false).expect("host list");
    assert_eq!(var.head.len(), 2, "second add merged into the same var");
    // other types/interfaces stay separate (h :72 map per type)
    assert!(df.get_list(FilterType::App, 2, false).is_none());
    assert!(df.get_list(FilterType::Host, 3, false).is_none());
}

#[test]
fn add_ip_noop_without_vartable() {
    // deviation (b): ground sfvt_add_str(nullptr, ...) returns SFIP_FAILURE
    // (sf_vartable.cc:217-218) — with vartable None the landed add_ip must
    // not create a list either.
    let mut df = DiscoveryFilter::default();
    df.add_ip(FilterType::User, 0, "3.3.3.0/24");
    assert!(df.get_list(FilterType::User, 0, false).is_none());
    df.add_ip_port(Direction::Client, 6, 80, "3.3.3.1");
    assert!(df
        .get_port_list(Direction::Client, DiscoveryFilter::proto_port_key(6, 80))
        .is_none());
}

#[test]
fn add_ip_port_get_port_list_roundtrip() {
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    let key = DiscoveryFilter::proto_port_key(6, 80);
    // cc :365-:386
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.2");
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.3");
    let var = df.get_port_list(Direction::Server, key).expect("server list");
    assert_eq!(var.head.len(), 2, "both adds merged into one var");
    // cc :388-:393 — missing key -> None
    assert!(df
        .get_port_list(Direction::Server, DiscoveryFilter::proto_port_key(17, 53))
        .is_none());
    // directions are separate caches (h :77)
    df.add_ip_port(Direction::Client, 6, 80, "10.0.0.1");
    assert_eq!(
        df.get_port_list(Direction::Client, key).expect("client list").head.len(),
        1
    );
}

// ===========================================================================
// (5) exclude_empty semantics (cc :353-:363)
// ===========================================================================

#[test]
fn get_list_exclude_empty_semantics() {
    // cc :358-:361: "If head is empty and the boolean flag is true, treat
    // every IP as excluded." Faithful equivalent: landed SfIpVar.head is a
    // Vec, so `head.is_empty()` == C `head == nullptr`.
    let mut df = DiscoveryFilter::default();
    // Seed an entry with an EMPTY head list directly (the parse faces always
    // produce nodes; the empty-head state is reachable via the public cache
    // fields — h :72 — which the twin is allowed to touch).
    df.intf_ip_list[FilterType::App as usize]
        .insert(DF_ANY_INTF, SfIpVar::default());
    assert!(
        df.get_list(FilterType::App, DF_ANY_INTF, false).is_some(),
        "exclude_empty=false returns the entry even with empty head"
    );
    assert!(
        df.get_list(FilterType::App, DF_ANY_INTF, true).is_none(),
        "exclude_empty=true hides the empty-head entry"
    );
    // A non-empty entry survives exclude_empty=true (cc :278 search use).
    let mut df2 = DiscoveryFilter::default();
    df2.vartable = Some(Vartable::new());
    df2.add_ip(FilterType::App, 0, "1.1.1.1");
    assert!(df2.get_list(FilterType::App, 0, true).is_some());
    // missing entry -> None regardless of the flag
    assert!(df2.get_list(FilterType::App, 9, true).is_none());
    assert!(df2.get_list(FilterType::App, 9, false).is_none());
}

// ===========================================================================
// (6) landing identity — FINALIZED LAST (house chicken-and-egg law): the
//     production file's size + md5, pinned via CARGO_MANIFEST_DIR (the
//     wave-4/U86 precedent — challenge_response_auth_parity_test.rs:716-737).
// ===========================================================================

#[test]
fn landing_identity() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/helpers/discovery_filter.rs");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        16339,
        "discovery_filter.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "dd2e76c3c88cb4a91f402bbe483d2e6c",
        "discovery_filter.rs md5 drifted — re-measure and re-pin"
    );
}