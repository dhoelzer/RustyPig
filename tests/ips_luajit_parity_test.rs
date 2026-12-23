//! Row 41: ips_luajit.cc (254 L, md5 8d10fe9048e9a73de4f4a46886311555)
//! -> ips_luajit.rs. The LUA-SCRIPT detection body: module ctor TAKES a
//! plugin key (cc:75), set() rides the QUOTED-STRING face (cc:101
//! get_unquoted_string), option ctor builds a per-thread Lua state vector
//! (cc:135-:142). THE ONLY landed module ctor taking a NAME arg; ONLY landed
//! body with the bare "~" param (cc:63); ONLY landed body mixing a single
//! CONFIG string seat (cc:153 mix_str(config)); ONLY landed record riding a
//! literal "tbd" name (cc:238); ONLY landed export that is a POINTER (cc:254).
//! CAT_READ override cc:121. Option class LuaJitOption (cc:109), module class
//! LuaJitModule (cc:72). No ground header artifact (ips_luajit.h does NOT exist).
use snort3::detection::rtn_checks::PROTO_BIT__TCP;
use snort3::framework::codec::API_RESERVED;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_luajit::{
    mod_ctor, opt_ctor, LUAJIT_API_TABLE, LUAJIT_API, LUAJIT_S_HELP,
    LUAJIT_S_PARAMS, LUAJIT_OPT_EVAL, LuaJitOption,
};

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

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_luajit.cc");
    assert!(cc.contains("#define opt_eval \"eval\""), "cc:43");
    assert!(cc.contains("\"LuaJIT arguments\""), "cc:64");
    assert!(cc.contains("class LuaJitModule : public Module"), "cc:72");
    assert!(cc.contains("class LuaJitOption : public IpsOption"), "cc:109");
    assert!(cc.contains("args = v.get_unquoted_string()"), "cc:101");
    assert!(cc.contains("config(\"args = { \" + mod->args + \"}\")"), "cc:133");
    assert!(cc.contains("mix_str(a,b,c,config.c_str())"), "cc:153");
    assert!(cc.contains("lua_getglobal(L, opt_eval)"), "cc:181");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:243");
    assert!(cc.contains("-1, PROTO_BIT__TCP,"), "cc:244");
    assert!(cc.contains("const IpsApi* ips_luajit = &ips_lua_api;"), "cc:254");
}

// ── r02: statics ───────────────────────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(LUAJIT_S_HELP, "rule option for detecting with Lua scripts", "cc:70");
    assert_eq!(LUAJIT_OPT_EVAL, "eval", "cc:43");
}

// ── r03: s_params face — the BARE "~" KEY (2 rows) ─────────────────────────
#[test]
fn r03_s_params() {
    assert_eq!(LUAJIT_S_PARAMS.len(), 2, "cc:61-:67 two rows: ~ + PT_MAX");
    let f = &LUAJIT_S_PARAMS[0];
    assert_eq!(f.name, Some("~"), "cc:63 THE BARE ~ KEY — unique to luajit");
    assert_eq!(f.ptype, PtType::PtString, "cc:63 PT_STRING");
    assert_eq!(f.deflt, None);
    let sentinel = &LUAJIT_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module ctor TAKES the name (the unique landed shape) ──────────────
#[test]
fn r04_module_ctor_takes_name() {
    let m = mod_ctor("my_lua_plugin");
    assert_eq!(m.base().get_name().unwrap(), "my_lua_plugin", "cc:75 Module(name, ...)");
    assert_eq!(m.base().get_help().unwrap(), LUAJIT_S_HELP, "cc:75 s_help");
    assert!(m.args.is_empty(), "cc:88 default args");
}

// ── r05: module begin() clears args ────────────────────────────────────────
#[test]
fn r05_module_begin() {
    let mut m = mod_ctor("p1");
    m.args = "some_lua".to_string();
    assert!(m.begin("x", 0), "cc:94 return true");
    assert!(m.args.is_empty(), "cc:93 args.clear()");
}

// ── r06: module set() rides the QUOTED-STRING face (cc:101) ────────────────
#[test]
fn r06_module_set_unquoted() {
    let mut m = mod_ctor("p1");
    let mut v1 = Value::from_str("\"lua_code_here\"");
    assert!(m.set("x", &mut v1), "cc:102 return true");
    assert_eq!(m.args, "lua_code_here", "cc:101 get_unquoted_string strips quotes");
    // an UNQUOTED value rides verbatim
    let mut v2 = Value::from_str("plain");
    assert!(m.set("x", &mut v2), "cc:102");
    assert_eq!(m.args, "plain", "cc:101 unquoted rides verbatim");
}

// ── r07: option ctor builds the config "args = { ... }" literal (cc:133) ───
#[test]
fn r07_option_ctor_config_build() {
    let opt = LuaJitOption::new("mykey", "arg1, arg2");
    assert_eq!(opt.config(), "args = { arg1, arg2 }", "cc:133 config build");
    assert_eq!(opt.my_name(), "mykey", "cc:133 my_name = snort_strdup(name)");
}

// ── r08: hash mixes the CONFIG string seat (cc:153) ────────────────────────
#[test]
fn r08_hash_config_seat() {
    let o1 = LuaJitOption::new("k", "a, b");
    let o2 = LuaJitOption::new("k", "a, b");
    assert_eq!(o1.hash(), o2.hash(), "same config -> same hash");
    let o3 = LuaJitOption::new("k", "x, y");
    assert_ne!(o1.hash(), o3.hash(), "cc:153 the config seat rides the hash");
}

// ── r09: operator== requires base name + config (cc:160-:166) ──────────────
#[test]
fn r09_option_eq() {
    let o1 = LuaJitOption::new("k", "a");
    let o2 = LuaJitOption::new("k", "a");
    assert!(o1.option_eq(o2.base(), o2.config()));
    // different config -> NOT eq
    let o3 = LuaJitOption::new("k", "b");
    assert!(!o1.option_eq(o3.base(), o3.config()), "cc:165-:166 config != rhs.config");
}

// ── r10: get_cursor_type rides CAT_READ (cc:121) ───────────────────────────
#[test]
fn r10_cursor_type() {
    let opt = LuaJitOption::new("k", "a");
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead, "cc:121 CAT_READ");
}

// ── r11: eval rides the un-landed Lua verdict (NO_MATCH default) ───────────
#[test]
fn r11_eval_default() {
    let opt = LuaJitOption::new("k", "a");
    let mut c = Cursor::default();
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch, "cc:193 the Lua eval default NO_MATCH");
}

// ── r12: opt_ctor chunk-null gate (cc:217-:218) ────────────────────────────
#[test]
fn r12_opt_ctor_chunk_gate() {
    let m = mod_ctor("p1");
    // the chunk-null gate -> None
    assert!(opt_ctor(&m, "").is_none(), "cc:217-:218 if ( !chunk ) return nullptr");
    // the happy path -> Some
    let opt = opt_ctor(&m, "lua_chunk").expect("ctor must produce Some");
    assert_eq!(opt.config(), "args = {  }", "cc:133 the empty-args config build");
}

// ── r13: record identity + the "tbd" name (cc:238) ─────────────────────────
#[test]
fn r13_record_identity() {
    assert_eq!(LUAJIT_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(LUAJIT_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(LUAJIT_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(LUAJIT_API.features, API_RESERVED, "cc:236 API_RESERVED");
    assert_eq!(LUAJIT_API.name, "tbd", "cc:238 THE ONLY landed literal-tbd name");
    assert_eq!(LUAJIT_API.help, "Lua JIT script for IPS rule option", "cc:239");
    assert_eq!(LUAJIT_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(LUAJIT_API.max_per_rule, -1, "cc:244 -1,");
    assert_eq!(LUAJIT_API.protos, PROTO_BIT__TCP, "cc:244 PROTO_BIT__TCP = 0x2");
    assert!(LUAJIT_API.mod_ctor && LUAJIT_API.mod_dtor);
    assert!(LUAJIT_API.ctor && LUAJIT_API.dtor);
    assert_eq!(LUAJIT_API_TABLE.len(), 1);
    assert!(std::ptr::eq(LUAJIT_API_TABLE[0], &LUAJIT_API));
}

// ── r14: the "~" param is unique to luajit (grep-proven ordinal) ───────────
#[test]
fn r14_bare_tilde_unique() {
    // the row-40 so cc:125 was the NAMED "~func" twin; the BARE "~" is unique
    let so = ground("ips_options/ips_so.cc");
    assert!(so.contains("\"~func\""), "so cc:125 named ~func");
    assert!(!so.contains("\"~\",") && !so.contains("\"~\","), "so does NOT ride the bare ~");
    // the bare ~ rides ONLY luajit cc:63
    let lj = ground("ips_options/ips_luajit.cc");
    assert!(lj.contains("{ \"~\", Parameter::PT_STRING"), "cc:63 the bare ~ key");
}

// ── r16: probe-parity (the example probe's exact sequence) ─────────────────
#[test]
fn r16_probe_parity() {
    let mut m = mod_ctor("p1");
    m.args = "some_lua".to_string();
    let r = m.begin("x", 0);
    assert!(r, "begin true");
    assert!(m.args.is_empty(), "args cleared, got [{}]", m.args);
    let mut v1 = Value::from_str("\"lua_code_here\"");
    let sr = m.set("x", &mut v1);
    assert!(sr, "set true");
    assert_eq!(m.args, "lua_code_here", "args set, got [{}]", m.args);
}

// ── r15: the Lua faces are presence-cites (NOT landed) ─────────────────────
#[test]
fn r15_lua_faces_presence() {
    let cc = ground("ips_options/ips_luajit.cc");
    assert!(cc.contains("lua_State* L = states[get_instance_id()]"), "cc:178 the state vector");
    assert!(cc.contains("lua_pcall(L, 0, 1, 0)"), "cc:183 the pcall");
    assert!(cc.contains("ScriptManager::get_chunk(key)"), "cc:215 the chunk manager");
    assert!(cc.contains("IpsManager::get_option_keyword()"), "cc:214 the keyword manager");
    // the record's opt_type DETECTION + the TCP mask cite
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:243");
    assert!(cc.contains("PROTO_BIT__TCP,"), "cc:244");
}