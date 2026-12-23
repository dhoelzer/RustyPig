//! Parity twin for network_inspectors/appid/ips_appid_option.cc.
//! Ground: network_inspectors/appid/ips_appid_option.cc 282 L / 8289 B /
//! md5 88d6998529135e4b06e6d42e4b285af3
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/appid_config_parity_test.rs (the house-md5 law: no
//! md5 crate, the twins carry their own helper).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use snort3::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{
    EvalStatus, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use snort3::ips_options::ips_appid_option::{
    appid_ips_ctor, appid_mod_ctor, appid_mod_dtor, appid_ips_dtor, AppIdEvalReadFace,
    AppIdIpsOption, AppIdOptionModule, APPID_API, APPID_S_HELP, APPID_S_NAME, IPS_APPID_API_TABLE,
};
use snort3::network_inspectors::appid::appid_config::{AppIdConfig, OdpContext};
use snort3::network_inspectors::appid::appid_session_api::{AppIdSessionApi, APP_ID_HTTP2};
use snort3::network_inspectors::appid::application_ids::ApplicationIds;
use snort3::network_inspectors::appid::app_info_table::APP_ID_NONE;
use snort3::network_inspectors::appid::appid_inspector::nin_appid;
use snort3::network_inspectors::appid::appid_inspector::APPID_INSPECTOR_NAME;
use snort3::network_inspectors::appid::appid_inspector::{
    inspector_record_to_base_api, ips_record_to_base_api, nin_appid_api_refs, nin_appid_base_apis,
    APPID_INSPECTOR_API, NIN_APPID_INSPECTOR, NIN_APPID_OPTION,
};
use snort3::network_inspectors::packet_capture::capture_module::CAPTURE_NAME;
use snort3::network_inspectors::packet_capture::packet_capture::PC_API;
use snort3::network_inspectors::port_scan::ps_module::PS_NAME;
use snort3::network_inspectors::port_scan::port_scan::{
    inspector_record_to_base_api as ps_inspector_record_to_base_api, nin_port_scan_api_refs, SP_API,
};
use snort3::network_inspectors::arp_spoof::arp_spoof_impls::{
    inspector_record_to_base_api as as_inspector_record_to_base_api, nin_arp_spoof_api_refs,
    ARP_SPOOF_API, MOD_NAME,
};
use snort3::network_inspectors::perf_monitor::perf_module::PERF_NAME;
use snort3::network_inspectors::perf_monitor::perf_monitor::{
    inspector_record_to_base_api as pm_inspector_record_to_base_api, nin_perf_monitor_api_refs,
    PM_API,
};
use snort3::network_inspectors::binder::bind_module::BIND_NAME;
use snort3::network_inspectors::binder::binder::{
    inspector_record_to_base_api as binder_inspector_record_to_base_api, nin_binder_api_refs, BIND_API,
};
use snort3::network_inspectors::normalize::norm_module_impls::NORM_NAME;
use snort3::network_inspectors::normalize::normalize_impls::{
    inspector_record_to_base_api as norm_inspector_record_to_base_api, nin_normalize_api_refs, NO_API,
};
use snort3::network_inspectors::network_inspectors::load_network_inspectors;
use snort3::managers::plugin_manager::PluginManager;
use snort3::framework::base_api::PlugType;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/appid/ips_appid_option.cc",
            ground_base()
        )
    })
    .as_str()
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

fn opt(table: &[&str]) -> AppIdIpsOption {
    AppIdIpsOption::new(table.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>())
}

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5).
// ---------------------------------------------------------------------

#[test]
fn test_ground_cc_identity() {
    let content = fs::read(ground_lit()).expect("Failed to read ground cc");
    assert_eq!(content.len(), 8289, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 282, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "88d6998529135e4b06e6d42e4b285af3",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Port existence + registration faces.
// ---------------------------------------------------------------------

#[test]
fn test_rust_port_exists() {
    let rust_path = "src/ips_options/ips_appid_option.rs";
    assert!(Path::new(rust_path).exists(), "Rust port file does not exist");
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    assert!(
        content.contains("pub struct AppIdIpsOption"),
        "AppIdIpsOption face not found"
    );
    // cc:46 s_name / cc:47-:48 s_help pins.
    assert_eq!(APPID_S_NAME, "appids");
    assert_eq!(APPID_S_HELP, "detection option for application ids");
}

#[test]
fn test_module_registered() {
    // The import at the top of this file (use
    // snort3::ips_options::ips_appid_option::AppIdIpsOption) compiles, and
    // the module line is registered in src/ips_options/mod.rs.
    let _ = AppIdIpsOption::new(BTreeSet::new());
    let mod_src = fs::read_to_string("src/ips_options/mod.rs").expect("Failed to read mod.rs");
    assert!(
        mod_src.contains("pub mod ips_appid_option;"),
        "ips_appid_option not registered in ips_options/mod.rs"
    );
}

// ---------------------------------------------------------------------
// Behavioral faces.
// ---------------------------------------------------------------------

#[test]
fn test_hash_fold() {
    // cc:69-:82: a = table size, b = base hash, c = 0, mix, per-name
    // mix_str, finalize. The fold must be deterministic (BTreeSet order)
    // and must differ from the base IpsOption::hash alone (the table seat
    // rides the fold).
    let o = opt(&["http", "ssh", "ftp"]);
    let h1 = o.hash();
    let h2 = o.hash();
    assert_eq!(h1, h2, "hash fold is not deterministic");
    assert_ne!(h1, o.base().hash(), "hash fold must differ from the base hash alone");
    // A different table must fold differently (size seat + name seats).
    let o2 = opt(&["http", "ssh", "ftp", "dns"]);
    assert_ne!(h1, o2.hash(), "different tables must fold differently");
    // Order-independence: the set folds the same regardless of insertion.
    let o3 = opt(&["ftp", "dns", "http", "ssh"]);
    let o4 = opt(&["ssh", "http", "dns", "ftp"]);
    assert_eq!(o3.hash(), o4.hash(), "hash fold must be order-independent");
}

#[test]
fn test_option_eq() {
    // cc:84-:90: base name equality AND table set equality.
    let a = opt(&["http", "ssh"]);
    let b = opt(&["http", "ssh"]);
    let c = opt(&["http"]);
    let d = opt(&["http", "ssh", "ftp"]);
    assert!(a.option_eq(b.base(), b.appid_table()), "equal tables must be ==");
    assert!(b.option_eq(a.base(), a.appid_table()), "equal tables must be == (symmetric)");
    assert!(!a.option_eq(c.base(), c.appid_table()), "different tables must be !=");
    assert!(!a.option_eq(d.base(), d.appid_table()), "different tables must be !=");
}

#[test]
fn test_match_id_against_rule() {
    // cc:92-:105 with an EMPTY app-info manager (nothing loaded): the
    // cc:94 `id <= APP_ID_NONE` guard rejects APP_ID_NONE (0) and every
    // non-positive id (including APP_ID_UNKNOWN -1); the cc:97 key lookup
    // yields nullptr for an unknown id, so it answers false.
    let config = AppIdConfig::new();
    let ctx = OdpContext::new(&config);
    let o = opt(&["http", "ssh"]);
    assert!(
        !o.match_id_against_rule(&ctx, APP_ID_NONE),
        "APP_ID_NONE must not match (cc:94-:95)"
    );
    assert!(
        !o.match_id_against_rule(&ctx, ApplicationIds::UNKNOWN as i32),
        "APP_ID_UNKNOWN (-1) must not match (cc:94-:95)"
    );
    assert!(
        !o.match_id_against_rule(&ctx, 12345),
        "an id with no key in an empty manager must not match (cc:97-:98)"
    );
}

#[test]
fn test_set_fold() {
    // cc:199-:221: comma-split + quote-strip + strdup_to_lower. The ground
    // csv split does NOT trim whitespace (std::getline on ','), so a
    // space-adjacent token keeps its space — the port mirrors that exactly.
    let mut m = AppIdOptionModule::new();
    assert!(m.set("http,ssh"));
    let want: BTreeSet<String> = ["http".to_string(), "ssh".to_string()].iter().cloned().collect();
    assert_eq!(m.appid_table, want, "plain comma list fold mismatch");

    // Quoted variant (cc:208-:212 quote strip).
    let mut m2 = AppIdOptionModule::new();
    assert!(m2.set("\"ftp\",\"ssh\""));
    let want2: BTreeSet<String> =
        ["ftp".to_string(), "ssh".to_string()].iter().cloned().collect();
    assert_eq!(m2.appid_table, want2, "quoted comma list fold mismatch");

    // cc:214 lowercasing: 'HTTP' folds to 'http'.
    let mut m3 = AppIdOptionModule::new();
    assert!(m3.set("HTTP"));
    assert!(m3.appid_table.contains("http"), "upper-case token must fold lower");

    // No-trim quirk (the ground std::getline path): 'http, ssh' yields
    // "http" and " ssh" (the space rides into the second token).
    let mut m4 = AppIdOptionModule::new();
    assert!(m4.set("http, ssh"));
    assert!(
        m4.appid_table.contains(" ssh"),
        "ground csv split does not trim whitespace — the space must ride"
    );

    // cc:193-:197 begin() clears the set.
    assert!(m4.begin());
    assert!(m4.appid_table.is_empty(), "begin() must clear the table");
    // cc:223-:226 end() answers true.
    assert!(m4.end());
}

#[test]
fn test_eval_no_flow() {
    // cc:114-:115 `if ( !p->flow ) return NO_MATCH;`
    let o = opt(&["http"]);
    let face = AppIdEvalReadFace {
        has_flow: false,
        ..Default::default()
    };
    let mut cursor = Cursor::default();
    assert_eq!(o.eval(&mut cursor, &face), EvalStatus::NoMatch);
}

#[test]
fn test_eval_no_session() {
    // cc:117-:120 `!session` leg: has_flow true but session None -> NO_MATCH.
    let o = opt(&["http"]);
    let face = AppIdEvalReadFace {
        has_flow: true,
        session: None,
        odp_ctxt_version: Some(1),
        pkt_thread_odp_ctxt_version: Some(1),
        odp_ctxt: None,
    };
    let mut cursor = Cursor::default();
    assert_eq!(o.eval(&mut cursor, &face), EvalStatus::NoMatch);
}

#[test]
fn test_eval_session_arms() {
    // Arm A (cc:127-:139): a non-http service folds the first-stream ids;
    // the match path rides a real odp context key. Arm B (cc:141-:157):
    // an http2 service with one hsession scans service/client/payload/misc.
    // Both arms answer NO_MATCH against an empty manager (no key resolves),
    // pinning the guard shapes without fabricating app-table data.
    let config = AppIdConfig::new();
    let ctx = OdpContext::new(&config);

    // Arm A: non-http service, no hsessions.
    let mut session = AppIdSessionApi::new();
    session.application_ids[0] = 443; // a non-http2/http3 service id seat
    let face_a = AppIdEvalReadFace {
        has_flow: true,
        session: Some(&session),
        odp_ctxt_version: Some(ctx.get_version()),
        pkt_thread_odp_ctxt_version: Some(ctx.get_version()),
        odp_ctxt: Some(&ctx),
    };
    let o = opt(&["http"]);
    let mut cursor = Cursor::default();
    assert_eq!(o.eval(&mut cursor, &face_a), EvalStatus::NoMatch);

    // Version-mismatch skip (cc:119-:122): session version != pkt version.
    let face_v = AppIdEvalReadFace {
        has_flow: true,
        session: Some(&session),
        odp_ctxt_version: Some(ctx.get_version() + 1),
        pkt_thread_odp_ctxt_version: Some(ctx.get_version()),
        odp_ctxt: Some(&ctx),
    };
    assert_eq!(o.eval(&mut cursor, &face_v), EvalStatus::NoMatch);

    // Arm B: http2 service with one hsession; the per-session scan runs and
    // answers NO_MATCH against the empty manager.
    let mut session_b = AppIdSessionApi::new();
    session_b.application_ids[0] = APP_ID_HTTP2;
    session_b.hsessions.push(Default::default());
    let face_b = AppIdEvalReadFace {
        has_flow: true,
        session: Some(&session_b),
        odp_ctxt_version: Some(ctx.get_version()),
        pkt_thread_odp_ctxt_version: Some(ctx.get_version()),
        odp_ctxt: Some(&ctx),
    };
    assert_eq!(o.eval(&mut cursor, &face_b), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------
// C-api registration faces (cc:228-:282).
// ---------------------------------------------------------------------

#[test]
fn test_api_record() {
    // cc:252-:275 the appid_option_api record — each slot matches the ground.
    assert_eq!(APPID_API.ptype, PT_IPS_OPTION, "ptype must be PT_IPS_OPTION (cc:255)");
    assert_eq!(
        APPID_API.size, IPSAPI_SIZEOF_IPS_API,
        "size must be the probe pin 136, never Rust size_of (cc:256)"
    );
    assert_eq!(APPID_API.api_version, IPSAPI_VERSION, "api_version must be (29<<16)|4 (cc:257)");
    assert_eq!(APPID_API.version, 0, "version must be 0 (cc:258)");
    // features API_RESERVED = 0 (cc:259 — NOT PLUGIN_SO_RELOAD like the fleet)
    assert_eq!(APPID_API.features, 0, "features must be API_RESERVED=0 (cc:259)");
    assert_eq!(APPID_API.options, 0, "options must be API_OPTIONS=0 (cc:260)");
    assert_eq!(APPID_API.name, APPID_S_NAME, "name must be s_name (cc:261)");
    assert_eq!(APPID_API.help, APPID_S_HELP, "help must be s_help (cc:262)");
    assert!(APPID_API.mod_ctor, "mod_ctor must be true (cc:263)");
    assert!(APPID_API.mod_dtor, "mod_dtor must be true (cc:264)");
    assert_eq!(
        APPID_API.opt_type,
        RuleOptType::OptTypeDetection as u32,
        "opt_type must be OPT_TYPE_DETECTION (cc:266)"
    );
    assert_eq!(APPID_API.max_per_rule, 0, "max_per_rule must be 0 (cc:267)");
    assert_eq!(
        APPID_API.protos,
        PROTO_BIT__TCP | PROTO_BIT__UDP,
        "protos must be TCP|UDP (cc:267)"
    );
    assert!(!APPID_API.pinit, "pinit must be nullptr (cc:268)");
    assert!(!APPID_API.pterm, "pterm must be nullptr (cc:269)");
    assert!(!APPID_API.tinit, "tinit must be nullptr (cc:270)");
    assert!(!APPID_API.tterm, "tterm must be nullptr (cc:271)");
    assert!(APPID_API.ctor, "ctor must be true (cc:272)");
    assert!(APPID_API.dtor, "dtor must be true (cc:273)");
    assert!(!APPID_API.verify, "verify must be nullptr (cc:274)");
}

#[test]
fn test_api_table() {
    // cc:282 `const BaseApi* ips_appid = &appid_option_api.base;` rides the
    // 19p IpsApiTable: the export table is the single record.
    assert_eq!(IPS_APPID_API_TABLE.len(), 1, "IPS_APPID_API_TABLE must have exactly 1 entry");
    assert!(
        std::ptr::eq(IPS_APPID_API_TABLE[0], &APPID_API),
        "the table entry must be &APPID_API"
    );
}

#[test]
fn test_ips_ctor() {
    // cc:241-:245 the option-constructing ctor: the ground casts p to
    // AppIdOptionModule* and returns `new AppIdIpsOption(m->appid_table)` —
    // the ctor COPIES the set into the new option (the cc:58 seat).
    let mut m = AppIdOptionModule::new();
    assert!(m.set("http,ssh,ftp"));
    let want: BTreeSet<String> =
        ["http".to_string(), "ssh".to_string(), "ftp".to_string()].iter().cloned().collect();

    // The ground ignores IpsInfo (cc:241 unnamed); ride a never-read carrier.
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn, None);

    let opt = appid_ips_ctor(&m, &info).expect("ctor must produce an option");
    assert_eq!(opt.appid_table(), &want, "the ctor must copy the module table (cc:244)");
    assert_eq!(opt.base().get_name(), APPID_S_NAME, "the option base name must be s_name");

    // The copy must be independent: mutating the module table after the ctor
    // must NOT change the option (the ground cc:58 seat-copy).
    assert!(m.set("dns"));
    assert_eq!(opt.appid_table(), &want, "the ctor table must be a COPY, not a borrow");

    // hash/eq reflect the copied table: a FRESH module over the original
    // table folds to the same hash and compares equal (cc:69-:90).
    let mut m2 = AppIdOptionModule::new();
    assert!(m2.set("http,ssh,ftp"));
    let opt2 = appid_ips_ctor(&m2, &info).expect("ctor must produce an option");
    assert_eq!(opt.hash(), opt2.hash(), "the copied tables must fold identically");
    assert!(opt.option_eq(opt2.base(), opt2.appid_table()), "equal tables must be ==");
    let opt3 = appid_ips_ctor(&m, &info).expect("ctor must produce an option");
    assert!(!opt.option_eq(opt3.base(), opt3.appid_table()), "the mutated table must differ");

    // The dtor faces are presence slots (Rust drops on scope exit).
    let m3 = appid_mod_ctor();
    appid_mod_dtor(m3);
    let _opt4 = appid_ips_ctor(&m, &info).expect("ctor must produce an option");
    appid_ips_dtor(_opt4);
}

// ---------------------------------------------------------------------
// nin_appid[] plugin-array walk (appid_inspector.cc cc:375-:382).
// ---------------------------------------------------------------------

#[test]
fn test_nin_appid_walk() {
    // cc:375-:382 `const BaseApi* nin_appid[] = { &appid_inspector_api.base,
    // ips_appid, nullptr };` — TWO real entries + the nullptr terminator.
    assert_eq!(
        nin_appid::count(),
        3,
        "nin_appid list length must be 2 real entries + 1 nullptr terminator (cc:375-:382)"
    );
    let n = nin_appid::names();
    assert_eq!(
        n,
        [Some(APPID_INSPECTOR_NAME), Some("appids"), None],
        "the walk must pin [inspector, ips_appid, nullptr] (cc:378-:380)"
    );
    // The second entry's name is the ips_appid option's s_name (the record
    // this file landed in Unit A): APPID_S_NAME "appids"
    // (ips_appid_option.rs :46; cc:379 `ips_appid,`).
    assert_eq!(
        n[1],
        Some(APPID_S_NAME),
        "the second entry must be the ips_appid option name (cc:379)"
    );
}

// ---------------------------------------------------------------------
// Unit C — the nin_appid[] BaseApi faces + the end-to-end registration
// proof (network_inspectors.cc:61 `PluginManager::load_plugins(nin_appid);`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_appid_bridge_faces() {
    // The two exported heads are the const-evaluated bridges of the landed
    // records (cc:378 `&appid_inspector_api.base,` + cc:379 `ips_appid,`),
    // and the loader face walks them in ground order.
    let insp = inspector_record_to_base_api(&APPID_INSPECTOR_API);
    assert_eq!(insp.plugin_type, PlugType::PtInspector, "inspector head must be PtInspector (cc:345)");
    assert_eq!(insp.size, 152, "inspector head size must be the 152 probe pin (cc:346)");
    assert_eq!(insp.api_version, APPID_INSPECTOR_API.api_version, "api_version must ride the record (cc:347)");
    assert_eq!(insp.features, APPID_INSPECTOR_API.features, "features must ride the record (cc:349)");
    assert_eq!(insp.options, None, "options seat maps API_OPTIONS=0 to None (cc:350)");
    assert_eq!(insp.name, Some(APPID_INSPECTOR_NAME), "name must be MOD_NAME (cc:351)");
    assert_eq!(insp.help, Some(APPID_INSPECTOR_API.help), "help must ride the record (cc:352)");

    let opt = ips_record_to_base_api(&APPID_API);
    assert_eq!(opt.plugin_type, PlugType::PtIpsOption, "option head must be PtIpsOption (cc:255)");
    assert_eq!(opt.size, 136, "option head size must be the 136 probe pin (cc:256)");
    assert_eq!(opt.api_version, APPID_API.api_version, "api_version must ride the record (cc:257)");
    assert_eq!(opt.features, 0, "features must be API_RESERVED=0 (cc:259)");
    assert_eq!(opt.options, None, "options seat maps API_OPTIONS=0 to None (cc:260)");
    assert_eq!(opt.name, Some(APPID_S_NAME), "name must be s_name (cc:261)");
    assert_eq!(opt.help, Some(APPID_API.help), "help must ride the record (cc:262)");

    // The const faces equal the bridge output (const-eval parity).
    assert_eq!(NIN_APPID_INSPECTOR.plugin_type, PlugType::PtInspector);
    assert_eq!(NIN_APPID_INSPECTOR.name, Some(APPID_INSPECTOR_NAME));
    assert_eq!(NIN_APPID_OPTION.plugin_type, PlugType::PtIpsOption);
    assert_eq!(NIN_APPID_OPTION.name, Some(APPID_S_NAME));

    // The value face: ground order — inspector first (cc:378), ips_appid
    // second (cc:379); the cc:380 nullptr rides the face length (19p).
    let apis = nin_appid_base_apis();
    assert_eq!(apis.len(), 2, "the value face carries the TWO real entries");
    assert_eq!(apis[0].name, Some(APPID_INSPECTOR_NAME), "entry 0 must be the inspector head (cc:378)");
    assert_eq!(apis[1].name, Some(APPID_S_NAME), "entry 1 must be the ips_appid head (cc:379)");

    // The load face: the &'static slice the loader feeds, same order.
    let refs = nin_appid_api_refs();
    assert_eq!(refs.len(), 2, "the load face carries the TWO real entries");
    assert_eq!(refs[0].name, Some(APPID_INSPECTOR_NAME), "load entry 0 must be the inspector head (cc:378)");
    assert_eq!(refs[1].name, Some(APPID_S_NAME), "load entry 1 must be the ips_appid head (cc:379)");
}

#[test]
fn test_nin_appid_registration() {
    // The end-to-end proof (network_inspectors.cc:61
    // `PluginManager::load_plugins(nin_appid);`): after the loader walks
    // the nin_appid heads, BOTH plug-map keys resolve. The load_set must
    // exist for the walk to land (register_plugin null-guards the plug
    // map, plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the other plugin_manager twins' posture).
    PluginManager::init();
    load_network_inspectors();

    // cc:378 `&appid_inspector_api.base,` — the inspector head registered.
    let appid = PluginManager::get_plugin(APPID_INSPECTOR_NAME);
    assert!(
        !appid.is_null(),
        "get_plugin(\"appid\") must resolve non-null after load_network_inspectors (cc:378 / network_inspectors.cc:61)"
    );

    // cc:379 `ips_appid,` — the appids option head registered.
    let appids = PluginManager::get_plugin(APPID_S_NAME);
    assert!(
        !appids.is_null(),
        "get_plugin(\"appids\") must resolve non-null after load_network_inspectors (cc:379 / network_inspectors.cc:61)"
    );

    // The stored api pointers round-trip to the exported heads (the walk
    // keys the map on api.name and stores the api seat, plugin_manager.rs:937-:963).
    let api0 = PluginManager::get_api(APPID_INSPECTOR_NAME);
    let api1 = PluginManager::get_api(APPID_S_NAME);
    assert!(!api0.is_null() && !api1.is_null(), "the stored api seats must round-trip");
    unsafe {
        assert_eq!((*api0).name, Some(APPID_INSPECTOR_NAME), "stored inspector api name must be \"appid\"");
        assert_eq!((*api1).name, Some(APPID_S_NAME), "stored option api name must be \"appids\"");
        assert_eq!((*api0).plugin_type, PlugType::PtInspector, "stored inspector api type must be PtInspector");
        assert_eq!((*api1).plugin_type, PlugType::PtIpsOption, "stored option api type must be PtIpsOption");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 1 — the nin_packet_capture[] registration proof
// (network_inspectors.cc:74 `PluginManager::load_plugins(nin_packet_capture);`
// under #ifdef STATIC_INSPECTORS; ground packet_capture.cc:384-:392
// `const BaseApi* nin_packet_capture[] = { &pc_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_packet_capture_registration() {
    // The end-to-end proof: after load_network_inspectors walks the
    // nin_packet_capture heads, the single cc:390 `&pc_api.base,` entry
    // resolves under its CAPTURE_NAME key ("packet_capture", the cc:365
    // name seat; capture_module.rs:50). The load_set must exist for the
    // walk to land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as test_nin_appid_registration).
    PluginManager::init();
    load_network_inspectors();

    // cc:390 `&pc_api.base,` — the packet_capture head registered.
    let pc = PluginManager::get_plugin(CAPTURE_NAME);
    assert!(
        !pc.is_null(),
        "get_plugin(\"packet_capture\") must resolve non-null after load_network_inspectors (cc:390 / network_inspectors.cc:74)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the pc_api base prefix (base_api.h:74-:86; cc:356-:369), so the
    // stored seat carries PtInspector + the CAPTURE_NAME/CAPTURE_HELP slots.
    let api = PluginManager::get_api(CAPTURE_NAME);
    assert!(!api.is_null(), "the stored packet_capture api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(CAPTURE_NAME), "stored api name must be CAPTURE_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:359)");
        assert_eq!((*api).help, Some(PC_API.help), "stored api help must ride CAPTURE_HELP (cc:366)");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 2 — the nin_port_scan[] registration proof
// (network_inspectors.cc:64 `PluginManager::load_plugins(nin_port_scan);`;
// ground port_scan.cc:515-:520 `const BaseApi* nin_port_scan[] =
// { &sp_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_port_scan_registration() {
    // The load face: ONE real head (the port_scan.cc:518 &sp_api.base
    // entry); the cc:519 nullptr rides the slice length (the 19p posture).
    let refs = nin_port_scan_api_refs();
    assert_eq!(refs.len(), 1, "the load face carries the ONE real head (cc:518)");
    assert_eq!(refs[0].name, Some(PS_NAME), "load head must be the sp_api base name (cc:518)");
    // Const-eval parity: the bridge of SP_API equals the storage head.
    let head = ps_inspector_record_to_base_api(&SP_API);
    assert_eq!(head.plugin_type, PlugType::PtInspector, "head must be PtInspector (cc:487)");
    assert_eq!(head.size, 152, "head size must be the 152 probe pin (cc:488)");
    assert_eq!(head.api_version, SP_API.api_version, "api_version must ride the record (cc:489)");
    assert_eq!(head.features, SP_API.features, "features must ride the record (cc:491)");
    assert_eq!(head.options, None, "options seat maps API_OPTIONS=0 to None (cc:492)");
    assert_eq!(head.name, Some(PS_NAME), "name must be PS_NAME (cc:493)");
    assert_eq!(head.help, Some(SP_API.help), "help must ride the record (cc:494)");

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_port_scan heads, the single cc:518 `&sp_api.base,` entry
    // resolves under its PS_NAME key (ps_module.rs:29). The load_set must
    // exist for the walk to land (register_plugin null-guards the plug
    // map, plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture
    // twins above).
    PluginManager::init();
    load_network_inspectors();

    // cc:518 `&sp_api.base,` — the port_scan head registered.
    let ps = PluginManager::get_plugin(PS_NAME);
    assert!(
        !ps.is_null(),
        "get_plugin(PS_NAME) must resolve non-null after load_network_inspectors (cc:518 / network_inspectors.cc:64)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the sp_api base prefix (base_api.h:74-:86; cc:484-:497), so the
    // stored seat carries PtInspector + the PS_NAME/PS_HELP slots.
    let api = PluginManager::get_api(PS_NAME);
    assert!(!api.is_null(), "the stored port_scan api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(PS_NAME), "stored api name must be PS_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:487)");
        assert_eq!((*api).help, Some(SP_API.help), "stored api help must ride PS_HELP (cc:494)");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 3 — the nin_arp_spoof[] registration proof
// (network_inspectors.cc:73 `PluginManager::load_plugins(nin_arp_spoof);`
// under #ifdef STATIC_INSPECTORS; ground arp_spoof.cc:314-:321
// `const BaseApi* nin_arp_spoof[] = { &as_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_arp_spoof_registration() {
    // The load face: ONE real head (the arp_spoof.cc:319 &as_api.base
    // entry); the cc:320 nullptr rides the slice length (the 19p posture).
    let refs = nin_arp_spoof_api_refs();
    assert_eq!(refs.len(), 1, "the load face carries the ONE real head (cc:319)");
    assert_eq!(refs[0].name, Some(MOD_NAME), "load head must be the as_api base name (cc:319)");
    // Const-eval parity: the bridge of ARP_SPOOF_API equals the storage head.
    let head = as_inspector_record_to_base_api(&ARP_SPOOF_API);
    assert_eq!(head.plugin_type, PlugType::PtInspector, "head must be PtInspector (cc:288)");
    assert_eq!(head.size, 152, "head size must be the 152 probe pin (cc:289)");
    assert_eq!(head.api_version, ARP_SPOOF_API.api_version, "api_version must ride the record (cc:290)");
    assert_eq!(head.features, ARP_SPOOF_API.features, "features must ride the record (cc:292)");
    assert_eq!(head.options, None, "options seat maps API_OPTIONS=0 to None (cc:293)");
    assert_eq!(head.name, Some(MOD_NAME), "name must be MOD_NAME (cc:294)");
    assert_eq!(head.help, Some(ARP_SPOOF_API.help), "help must ride the record (cc:295)");

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_arp_spoof heads, the single cc:319 `&as_api.base,` entry
    // resolves under its MOD_NAME key (arp_module.h :26; the constant is
    // imported, not hardcoded). The load_set must exist for the walk to
    // land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture/
    // port_scan twins above).
    PluginManager::init();
    load_network_inspectors();

    // cc:319 `&as_api.base,` — the arp_spoof head registered.
    let as_plug = PluginManager::get_plugin(MOD_NAME);
    assert!(
        !as_plug.is_null(),
        "get_plugin(MOD_NAME) must resolve non-null after load_network_inspectors (cc:319 / network_inspectors.cc:73)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the as_api base prefix (base_api.h:74-:86; cc:285-:298), so the
    // stored seat carries PtInspector + the MOD_NAME/MOD_HELP slots.
    let api = PluginManager::get_api(MOD_NAME);
    assert!(!api.is_null(), "the stored arp_spoof api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(MOD_NAME), "stored api name must be MOD_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:288)");
        assert_eq!((*api).help, Some(ARP_SPOOF_API.help), "stored api help must ride MOD_HELP (cc:295)");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 4 — the nin_perf_monitor[] registration proof
// (network_inspectors.cc:63 `PluginManager::load_plugins(nin_perf_monitor);`;
// ground perf_monitor.cc:604-:608 `const BaseApi* nin_perf_monitor[] =
// { &pm_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_perf_monitor_registration() {
    // The load face: ONE real head (the perf_monitor.cc:606 &pm_api.base
    // entry); the cc:607 nullptr rides the slice length (the 19p posture).
    let refs = nin_perf_monitor_api_refs();
    assert_eq!(refs.len(), 1, "the load face carries the ONE real head (cc:606)");
    assert_eq!(refs[0].name, Some(PERF_NAME), "load head must be the pm_api base name (cc:606)");
    // Const-eval parity: the bridge of PM_API equals the storage head.
    let head = pm_inspector_record_to_base_api(&PM_API);
    assert_eq!(head.plugin_type, PlugType::PtInspector, "head must be PtInspector (cc:579)");
    assert_eq!(head.size, 152, "head size must be the 152 probe pin (cc:580)");
    assert_eq!(head.api_version, PM_API.api_version, "api_version must ride the record (cc:581)");
    assert_eq!(head.features, PM_API.features, "features must ride the record (cc:583)");
    assert_eq!(head.options, None, "options seat maps API_OPTIONS=0 to None (cc:584)");
    assert_eq!(head.name, Some(PERF_NAME), "name must be PERF_NAME (cc:585)");
    assert_eq!(head.help, Some(PM_API.help), "help must ride the record (cc:586)");

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_perf_monitor heads, the single cc:606 `&pm_api.base,` entry
    // resolves under its PERF_NAME key (perf_module.rs:70; the constant is
    // imported, not hardcoded). The load_set must exist for the walk to
    // land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture/
    // port_scan/arp_spoof twins above).
    PluginManager::init();
    load_network_inspectors();

    // cc:606 `&pm_api.base,` — the perf_monitor head registered.
    let pm = PluginManager::get_plugin(PERF_NAME);
    assert!(
        !pm.is_null(),
        "get_plugin(PERF_NAME) must resolve non-null after load_network_inspectors (cc:606 / network_inspectors.cc:63)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the pm_api base prefix (base_api.h:74-:86; cc:578-:589), so the
    // stored seat carries PtInspector + the PERF_NAME/PERF_HELP slots.
    let api = PluginManager::get_api(PERF_NAME);
    assert!(!api.is_null(), "the stored perf_monitor api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(PERF_NAME), "stored api name must be PERF_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:579)");
        assert_eq!((*api).help, Some(PM_API.help), "stored api help must ride PERF_HELP (cc:586)");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 5 — the nin_binder[] registration proof
// (network_inspectors.cc:49-:55 the network_inspectors[] array's first
// head cc:51 `nin_binder,`, fed by cc:59
// `PluginManager::load_plugins(network_inspectors);`; ground
// binder.cc:1139-:1167 `static const InspectApi bind_api = {...};` +
// cc:1167 `const BaseApi* nin_binder = &bind_api.base;`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_binder_registration() {
    // The load face: ONE real head (the binder.cc:1167 &bind_api.base
    // entry); the ground nin_binder is a BARE POINTER, but the port's
    // load_plugins takes a slice, so the cc:54 nullptr terminator rides
    // the slice length (the 19p posture).
    let refs = nin_binder_api_refs();
    assert_eq!(refs.len(), 1, "the load face carries the ONE real head (cc:1167)");
    assert_eq!(refs[0].name, Some(BIND_NAME), "load head must be the bind_api base name (cc:1167)");
    // Const-eval parity: the bridge of BIND_API equals the storage head.
    let head = binder_inspector_record_to_base_api(&BIND_API);
    assert_eq!(head.plugin_type, PlugType::PtInspector, "head must be PtInspector (cc:1142)");
    assert_eq!(head.size, 152, "head size must be the 152 probe pin (cc:1143)");
    assert_eq!(head.api_version, BIND_API.api_version, "api_version must ride the record (cc:1144)");
    assert_eq!(head.features, BIND_API.features, "features must ride the record (cc:1146)");
    assert_eq!(head.options, None, "options seat maps API_OPTIONS=0 to None (cc:1147)");
    assert_eq!(head.name, Some(BIND_NAME), "name must be BIND_NAME (cc:1148)");
    assert_eq!(head.help, Some(BIND_API.help), "help must ride the record (cc:1149)");

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_binder head, the single cc:1167 `&bind_api.base` entry resolves
    // under its BIND_NAME key (bind_module.rs :53; the constant is
    // imported, not hardcoded). The load_set must exist for the walk to
    // land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture/
    // port_scan/arp_spoof/perf_monitor twins above).
    PluginManager::init();
    load_network_inspectors();

    // cc:1167 `&bind_api.base,` — the binder head registered.
    let binder = PluginManager::get_plugin(BIND_NAME);
    assert!(
        !binder.is_null(),
        "get_plugin(BIND_NAME) must resolve non-null after load_network_inspectors (cc:1167 / network_inspectors.cc:51)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the bind_api base prefix (base_api.h:74-:86; cc:1141-:1152), so
    // the stored seat carries PtInspector + the BIND_NAME/BIND_HELP slots.
    let api = PluginManager::get_api(BIND_NAME);
    assert!(!api.is_null(), "the stored binder api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(BIND_NAME), "stored api name must be BIND_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:1142)");
        assert_eq!((*api).help, Some(BIND_API.help), "stored api help must ride BIND_HELP (cc:1149)");
    }
}

// ---------------------------------------------------------------------
// Class A campaign task 6 — the nin_normalize registration proof
// (network_inspectors.cc:49-:55 the network_inspectors[] array's second
// head cc:52 `nin_normalize,`, fed by cc:59
// `PluginManager::load_plugins(network_inspectors);`; ground
// normalize.cc:323-:351 `static const InspectApi no_api = {...};` +
// cc:351 `const BaseApi* nin_normalize = &no_api.base;`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_normalize_registration() {
    // The load face: ONE real head (the normalize.cc:351 &no_api.base
    // entry); the ground nin_normalize is a BARE POINTER, but the port's
    // load_plugins takes a slice, so the cc:54 nullptr terminator rides
    // the slice length (the 19p posture).
    let refs = nin_normalize_api_refs();
    assert_eq!(refs.len(), 1, "the load face carries the ONE real head (cc:351)");
    assert_eq!(refs[0].name, Some(NORM_NAME), "load head must be the no_api base name (cc:351)");
    // Const-eval parity: the bridge of NO_API equals the storage head.
    let head = norm_inspector_record_to_base_api(&NO_API);
    assert_eq!(head.plugin_type, PlugType::PtInspector, "head must be PtInspector (cc:326)");
    assert_eq!(head.size, 152, "head size must be the 152 probe pin (cc:327)");
    assert_eq!(head.api_version, NO_API.api_version, "api_version must ride the record (cc:328)");
    assert_eq!(head.features, NO_API.features, "features must ride the record (cc:330)");
    assert_eq!(head.options, None, "options seat maps API_OPTIONS=0 to None (cc:331)");
    assert_eq!(head.name, Some(NORM_NAME), "name must be NORM_NAME (cc:332)");
    assert_eq!(head.help, Some(NO_API.help), "help must ride the record (cc:333)");

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_normalize head, the single cc:351 `&no_api.base` entry resolves
    // under its NORM_NAME key (norm_module_impls.rs:34; the constant is
    // imported, not hardcoded). The load_set must exist for the walk to
    // land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture/
    // port_scan/arp_spoof/perf_monitor/binder twins above).
    PluginManager::init();
    load_network_inspectors();

    // cc:351 `&no_api.base` — the normalize head registered.
    let norm = PluginManager::get_plugin(NORM_NAME);
    assert!(
        !norm.is_null(),
        "get_plugin(NORM_NAME) must resolve non-null after load_network_inspectors (cc:351 / network_inspectors.cc:52)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the no_api base prefix (base_api.h:74-:86; cc:325-:336), so the
    // stored seat carries PtInspector + the NORM_NAME/NORM_HELP slots.
    let api = PluginManager::get_api(NORM_NAME);
    assert!(!api.is_null(), "the stored normalize api seat must round-trip");
    unsafe {
        assert_eq!((*api).name, Some(NORM_NAME), "stored api name must be NORM_NAME");
        assert_eq!((*api).plugin_type, PlugType::PtInspector, "stored api type must be PtInspector (cc:326)");
        assert_eq!((*api).help, Some(NO_API.help), "stored api help must ride NORM_HELP (cc:333)");
    }
}