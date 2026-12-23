//! Row 40: ips_so.cc (247 L, md5 8c7e48b8e2068b083ae4cc45addf5024)
//! -> ips_so.rs. The DYNAMIC-FUNCTION dispatch body: ctor takes a plugin id
//! plus so name plus relative flag plus eval-func plus data (cc:45); eval
//! (cc:113) is a pure function-pointer delegate. FIRST landed body to ride
//! API_RESERVED (cc:224); ONLY landed body whose hash mixes STRING seats
//! (mix_str soid + so, cc:88-:89); ONLY landed ctor with TWO ParseError
//! failure paths; CAT_READ override (cc:57). Option class SoOption (cc:42),
//! module class SoModule (cc:137). No ground header (ips_so.h does NOT exist).
use snort3::framework::codec::API_RESERVED;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_so::{
    mod_ctor, so_ctor, SO_API_TABLE, SO_API, SO_S_HELP, SO_S_NAME, SO_S_PARAMS, SoOption,
};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

fn info() -> IpsInfo {
    let otn = Rc::new(RefCell::new(snort3::detection::treenodes::OptTreeNode::new()));
    IpsInfo::new(otn, None)
}

/// A trivial eval closure the twin injects (the so_manager plugin layer is
/// NOT landed — the ground cc:201 get_so_eval face has no Rust owner).
fn trivial_eval() -> snort3::ips_options::ips_so::SoEvalFunc {
    Arc::new(|_c: &mut Cursor| EvalStatus::Match)
}

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_so.cc");
    assert!(cc.contains("#define s_name \"so\""), "cc:38");
    assert!(cc.contains("\"rule option to call custom eval function\""), "cc:134-135");
    assert!(cc.contains("class SoOption : public IpsOption"), "cc:42");
    assert!(cc.contains("class SoModule : public Module"), "cc:137");
    assert!(cc.contains("Parameter::PT_IMPLIED"), "cc:128");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:231");
    assert!(cc.contains("API_RESERVED,"), "cc:224");
    assert!(cc.contains("mix_str(a,b,c,soid.c_str())"), "cc:88");
    assert!(cc.contains("return func(data, c, p);"), "cc:116");
    assert!(cc.contains("static const IpsApi so_api"), "cc:217");
}

// ── r02: statics ───────────────────────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(SO_S_NAME, "so");
    assert_eq!(SO_S_HELP, "rule option to call custom eval function");
}

// ── r03: s_params face (3 rows: ~func STRING + relative PT_IMPLIED + sentinel) ─
#[test]
fn r03_s_params() {
    assert_eq!(SO_S_PARAMS.len(), 3);
    let f = &SO_S_PARAMS[0];
    assert_eq!(f.name, Some("~func"));
    assert_eq!(f.ptype, PtType::PtString, "cc:125 PT_STRING");
    assert_eq!(f.deflt, None);
    let r = &SO_S_PARAMS[1];
    assert_eq!(r.name, Some("relative"));
    assert_eq!(r.ptype, PtType::PtImplied, "cc:128 PT_IMPLIED");
    let sentinel = &SO_S_PARAMS[2];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module begin() resets BOTH members ────────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = mod_ctor();
    m.name = "my_func".to_string();
    m.relative_flag = true;
    assert!(m.begin("so", 0));
    assert!(m.name.is_empty(), "cc:158 name.clear()");
    assert!(!m.relative_flag, "cc:159 relative_flag = false");
}

// ── r05: module set() two-param dispatch ───────────────────────────────────
#[test]
fn r05_module_set() {
    static P_FUNC: Parameter = Parameter { name: Some("~func"), ptype: PtType::PtString, deflt: None };
    static P_REL: Parameter = Parameter { name: Some("relative"), ptype: PtType::PtImplied, deflt: None };
    let mut m = mod_ctor();
    let mut v1 = Value::from_str("eval_my_so");
    v1.set_param(&P_FUNC);
    assert!(m.set("so", &mut v1), "cc:166 name write");
    assert_eq!(m.name, "eval_my_so", "cc:166 get_string");
    let mut v2 = Value::from_str("");
    v2.set_param(&P_REL);
    assert!(m.set("so", &mut v2), "cc:169 relative write");
    assert!(m.relative_flag, "cc:169 relative_flag = true");
}

// ── r06: option ctor copies FIVE members; soid empty -> None (cc:196) ──────
#[test]
fn r06_option_ctor_and_soid_gate() {
    let mut m = mod_ctor();
    m.name = "eval_fn".to_string();
    m.relative_flag = true;
    // the no-soid ParseError path (cc:196-:200) -> None
    assert!(so_ctor(&m, &mut info(), "", trivial_eval()).is_none(), "cc:196 no-soid -> nullptr");
    // the happy path (cc:209) -> Some
    let opt = so_ctor(&m, &mut info(), "so-123", trivial_eval()).expect("ctor must produce Some");
    assert_eq!(opt.soid(), "so-123", "cc:209 soid copy");
    assert!(opt.is_relative(), "cc:209 relative copy");
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead, "cc:57 CAT_READ");
}

// ── r07: hash reads relative+base+soid+so (mix_str STRING seats) ───────────
#[test]
fn r07_hash_and_eq() {
    let o1 = SoOption::new("so-1", "libfoo.so", false, trivial_eval(), 0);
    let o2 = SoOption::new("so-1", "libfoo.so", false, trivial_eval(), 0);
    assert_eq!(o1.hash(), o2.hash());
    assert!(o1.option_eq(o2.base(), o2.soid(), "libfoo.so", o2.is_relative()));
    // different soid -> NOT eq
    let o3 = SoOption::new("so-2", "libfoo.so", false, trivial_eval(), 0);
    assert!(!o1.option_eq(o3.base(), o3.soid(), "libfoo.so", o3.is_relative()));
    // different so -> NOT eq
    let o4 = SoOption::new("so-1", "libbar.so", false, trivial_eval(), 0);
    assert!(!o1.option_eq(o4.base(), o4.soid(), "libbar.so", o4.is_relative()));
    // different relative -> NOT eq
    let o5 = SoOption::new("so-1", "libfoo.so", true, trivial_eval(), 0);
    assert!(!o1.option_eq(o5.base(), o5.soid(), "libfoo.so", o5.is_relative()));
    // the string seats ride the hash
    assert_ne!(o1.hash(), o3.hash(), "cc:88 mix_str(soid) rides the hash");
}

// ── r08: eval delegates to the stored closure (the TWO-LINE body) ──────────
#[test]
fn r08_eval_delegates() {
    let opt = SoOption::new("so-1", "libfoo.so", false, trivial_eval(), 0);
    let mut c = Cursor::default();
    assert_eq!(opt.eval(&mut c), EvalStatus::Match, "cc:116 func(data, c, p) delegate");
}

// ── r09: eval — a NO_MATCH closure rides through ───────────────────────────
#[test]
fn r09_eval_nomatch_closure() {
    let nm: snort3::ips_options::ips_so::SoEvalFunc = Arc::new(|_c: &mut Cursor| EvalStatus::NoMatch);
    let opt = SoOption::new("so-1", "libfoo.so", false, nm, 0);
    let mut c = Cursor::default();
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch, "cc:116 the closure's verdict rides through");
}

// ── r10: is_relative rides the STORED flag (NOT a literal) ─────────────────
#[test]
fn r10_is_relative_rides_flag() {
    let opt_r = SoOption::new("so-1", "libfoo.so", true, trivial_eval(), 0);
    assert!(opt_r.is_relative(), "cc:52 stored flag true");
    let opt_n = SoOption::new("so-1", "libfoo.so", false, trivial_eval(), 0);
    assert!(!opt_n.is_relative(), "cc:52 stored flag false — NOT a literal true");
}

// ── r11: record identity + export table ────────────────────────────────────
#[test]
fn r11_record_identity() {
    assert_eq!(SO_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(SO_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(SO_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(SO_API.features, API_RESERVED, "cc:224 API_RESERVED — FIRST landed body to ride it");
    assert_eq!(SO_API.name, SO_S_NAME);
    assert_eq!(SO_API.help, SO_S_HELP);
    assert_eq!(SO_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(SO_API.max_per_rule, -1, "cc:232 -1,");
    assert_eq!(SO_API.protos, 0, "cc:232 0x0,");
    assert!(SO_API.mod_ctor && SO_API.mod_dtor);
    assert!(SO_API.ctor && SO_API.dtor);
    assert_eq!(SO_API_TABLE.len(), 1);
    assert!(std::ptr::eq(SO_API_TABLE[0], &SO_API));
}

// ── r12: the record's API_RESERVED is the ONLY landed 0-features DETECTION ─
#[test]
fn r12_api_reserved_unique() {
    // ber_skip/icmp_id/icmp_seq rode PLUGIN_SO_RELOAD (0x1) or 0; so rides API_RESERVED (0)
    let bs = ground("ips_options/ips_ber_skip.cc");
    assert!(bs.contains("PLUGIN_SO_RELOAD,"), "ber_skip cc:202 rode PLUGIN_SO_RELOAD");
    let ii = ground("ips_options/ips_icmp_id.cc");
    assert!(ii.contains("PLUGIN_SO_RELOAD,"), "icmp_id rode PLUGIN_SO_RELOAD");
    // so cc:224 is the API_RESERVED twin
    let so = ground("ips_options/ips_so.cc");
    assert!(so.contains("API_RESERVED,"), "cc:224 API_RESERVED seat");
    assert!(!so.contains("PLUGIN_SO_RELOAD,"), "so does NOT ride PLUGIN_SO_RELOAD");
}

// ── r13: mix_str face (ground cites) ───────────────────────────────────────
#[test]
fn r13_mix_str_face() {
    let h = ground("hash/hash_key_operations.h");
    assert!(h.contains("mix_str"), "hash_key_operations.h mix_str face");
    // the Rust face mirrors the ground: mix_str(a,b,c,s,n) + finalize(a,b,c)
    let mut a = 0u32;
    let mut b = 0u32;
    let mut c = 0u32;
    snort3::hash::mix_str(&mut a, &mut b, &mut c, b"so-1", 0);
    snort3::hash::finalize(&mut a, &mut b, &mut c);
    assert_ne!(c, 0, "the mix_str + finalize face produces a non-zero c");
}

// ── r14: SoEvalFunc type (ground cites so_rule.h :49) ──────────────────────
#[test]
fn r14_so_eval_func_type() {
    let sr = ground("framework/so_rule.h");
    assert!(sr.contains("SoEvalFunc"), "so_rule.h :49 SoEvalFunc typedef");
    assert!(sr.contains("EvalStatus (* SoEvalFunc)"), "the ground eval-func pointer shape");
}

// ── r15: the so_manager faces (NOT landed — presence cites) ────────────────
#[test]
fn r15_so_manager_faces() {
    let sm = ground("managers/so_manager.h");
    assert!(sm.contains("get_so_eval"), "so_manager.h :39 get_so_eval face");
    assert!(sm.contains("delete_so_data"), "so_manager.h delete_so_data face (cc:82 dtor)");
    // the Rust IpsInfo has NO soid seat — the ground cc:194 get_soid face
    // is NOT landed; the soid rides the caller-supplied seat.
    let ii = ground("framework/ips_option.h");
    assert!(ii.contains("get_soid"), "ips_option.h :148 get_soid face");
}
// ============================================================================
// U43: typed SoPlug wrapper + SoManager::get_interface real pin (2026-12-20)
// ============================================================================
//
// Ground: so_manager.cc:215-245 (SoPlug class) + :247-248 (get_interface).
//
// ```cpp
// class SoPlug : public PlugInterface
// {
// public:
//     SoPlug(const SoApi* api) : api(api) { }
//     void global_init() override { if ( api->pinit ) api->pinit(); }
//     void global_term() override { if ( api->pterm ) api->pterm(); }
//     void thread_init() override { if ( api->tinit ) api->tinit(); }
//     void thread_term() override { if ( api->tterm ) api->tterm(); }
//     const SoApi* api;
// };
//
// PlugInterface* SoManager::get_interface(const SoApi* api)
// { return new SoPlug(api); }
// ```
//
// Unlike U42's CodecApiWrapper (presence bools), SoApi carries REAL fn
// pointers (Option<unsafe extern "C" fn()>), so the four lifecycle faces
// actually CALL the api functions — faithful, no CITED-DEV.

#[test]
fn u43_so_plug_typed_pin() {
    use snort3::framework::so_rule::SoApi;
    use snort3::managers::so_manager::{SoManager, SoPlug};

    let rec = SoApi::default();
    let rec_ptr = &rec as *const SoApi;

    // get_interface returns a non-null pin for a real SoApi.
    let pin = SoManager::get_interface(rec_ptr);
    assert!(!pin.is_null(), "get_interface must return non-null for real SoApi");

    // The pin is a SoPlug holding the api pointer.
    let plug = unsafe { &*(pin as *const SoPlug) };
    assert!(std::ptr::eq(plug.api, rec_ptr), "SoPlug must hold the SoApi pointer");

    // PlugInterface posture: instantiated starts at 0 (plug_interface.h:47).
    assert_eq!(plug.plug.instantiated, 0, "PlugInterface::new() posture");

    // Free the pin.
    unsafe {
        drop(Box::from_raw(pin as *mut SoPlug));
    }
}

#[test]
fn u43_so_plug_null_api() {
    use snort3::managers::so_manager::SoManager;

    // Null api -> null pin (the ground would crash; the Rust guard is faithful).
    let pin = SoManager::get_interface(std::ptr::null());
    assert!(pin.is_null(), "null api must return null pin");
}

#[test]
fn u43_so_plug_lifecycle_faces_call() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use snort3::framework::so_rule::SoApi;
    use snort3::managers::so_manager::{SoManager, SoPlug};

    static PINIT_COUNT: AtomicU32 = AtomicU32::new(0);
    static PTERM_COUNT: AtomicU32 = AtomicU32::new(0);
    static TINIT_COUNT: AtomicU32 = AtomicU32::new(0);
    static TTERM_COUNT: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn pinit() { PINIT_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn pterm() { PTERM_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn tinit() { TINIT_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn tterm() { TTERM_COUNT.fetch_add(1, Ordering::SeqCst); }

    let rec = SoApi {
        pinit: Some(pinit),
        pterm: Some(pterm),
        tinit: Some(tinit),
        tterm: Some(tterm),
        ..Default::default()
    };

    let pin = SoManager::get_interface(&rec as *const SoApi);
    assert!(!pin.is_null());

    let plug = unsafe { &mut *(pin as *mut SoPlug) };
    plug.global_init();
    plug.global_term();
    plug.thread_init();
    plug.thread_term();

    // The four lifecycle faces actually CALLED the api fn pointers.
    assert_eq!(PINIT_COUNT.load(Ordering::SeqCst), 1, "pinit must be called");
    assert_eq!(PTERM_COUNT.load(Ordering::SeqCst), 1, "pterm must be called");
    assert_eq!(TINIT_COUNT.load(Ordering::SeqCst), 1, "tinit must be called");
    assert_eq!(TTERM_COUNT.load(Ordering::SeqCst), 1, "tterm must be called");

    // Null-guard legs: null api -> faces are no-ops (no crash).
    let null_plug = SoPlug::new(std::ptr::null());
    let mut np = null_plug;
    np.global_init();
    np.global_term();
    np.thread_init();
    np.thread_term();
    // No panic = pass.

    unsafe {
        drop(Box::from_raw(pin as *mut SoPlug));
    }
}
