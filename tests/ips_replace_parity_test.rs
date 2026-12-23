//! Row-44 parity twin: ips_replace.cc (297 L, md5
//! e83fb64c89f2a46ef763bfb905d16644) -> src/ips_options/ips_replace.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_replace.cc) and pins the landed
//! module against it. The row-44 laws pinned here:
//!   * replace is the PAYLOAD-OVERWRITE body: config seat `string repl`
//!     (cc:107), landed as Vec<u8> (the porting law).
//!   * hash mixes the raw repl bytes: a=IpsOption::hash()/b=repl.size()/
//!     c=0, mix + mix_str(repl) + finalize (cc:127-:139) — the string-repl
//!     hash (the file_type cc:64 bitset-STRING hash is the ONLY other
//!     string-mix seat; replace is the ONLY raw-repl-byte mix).
//!   * operator== rides the base name gate (cc:143 IpsOption::operator==)
//!     + the repl equality (cc:147 repl != rhs.repl).
//!   * eval (cc:153-:172): the cooked gate (cc:157), the pkt_data gate
//!     (cc:160) and the pos-size gate (cc:163) ride the LANDED Cursor faces;
//!     the replace_ok verdict (cc:166) rides the caller (IpsContext.conf
//!     un-landed).
//!   * action (cc:174-:191) — THE FIRST landed action override (rows 19a-43
//!     rode NO action; the ground base virtual is ips_option.h:94). The
//!     bounds gate + add_replacement (cc:190) ride as cites (the Packet
//!     data/dsize faces un-landed).
//!   * is_agent (cc:91-:92 literal TRUE) — THE ONLY landed body overriding
//!     it (ground ips_option.h:88; ips_replace.cc is the ONLY ground body
//!     holding it, measured grep-1). is_relative (cc:94-:95 literal TRUE) —
//!     the THIRD landed body (ber_data/ber_skip/replace, mod.rs :300).
//!   * the per-instance `match` seat (cc:108 `const uint8_t** match` sized
//!     by ThreadConfig::get_instance_max, cc:113) — store/pending/pos
//!     index it by get_instance_id (cc:97-:104).
//!   * replace_parse (cc:41-:50) rides the LANDED parse_byte_code
//!     (parse_utils.rs :53); the cc:47-:49 ParseError negate leg rides as a
//!     cite (the ParseError face un-landed).
//!   * the api record: OPT_TYPE_DETECTION (cc:278) + `0, 0,` (cc:279 — the
//!     file_type cc:265 posture), PLUGIN_SO_RELOAD (cc:271), ctor+dtor TRUE
//!     (cc:284-:285).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law: importing
//! a trait with a same-named default method hijacks m.begin()/m.set() to the
//! TRAIT default; the replace write seats ride the INHERENT faces).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus, IpsOption, OptionType};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_replace::{
    replace_ctor, replace_dtor, replace_ok, replace_parse, mod_ctor, mod_dtor, REPLACE_API,
    REPLACE_API_TABLE, REPLACE_S_HELP, REPLACE_S_NAME, REPLACE_S_PARAMS, ReplModule, ReplaceOption,
};
use snort3::main::snort_configp::SnortConfig;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_replace.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_replace.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("s_name \"replace\""), "s_name literal cc:72");
    assert!(
        g.contains("rule option to overwrite payload data"),
        "s_help literal cc:205"
    );
    assert!(g.contains("\"~\""), "bare ~ param cc:198");
    assert!(
        g.contains("byte code to replace with"),
        "param help cc:199"
    );
    // the landed consts mirror the ground literals.
    assert_eq!(REPLACE_S_NAME, "replace");
    assert!(REPLACE_S_HELP.contains("overwrite payload data"));
    assert_eq!(REPLACE_S_PARAMS.len(), 2);
    assert_eq!(REPLACE_S_PARAMS[0].name, Some("~"));
    assert_eq!(REPLACE_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(REPLACE_S_PARAMS[1].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the repl config seat (cc:107) — Vec<u8>, copies the ctor string.
// ----------------------------------------------------------------------------
#[test]
fn r02_repl_seat() {
    let g = ground();
    assert!(g.contains("string repl;"), "repl member cc:107");
    assert!(g.contains("repl = s;"), "ctor copy cc:118");
    let opt = ReplaceOption::new(b"HELLO");
    // the repl seat carries the ctor bytes (porting law: Vec<u8>).
    let h = opt.hash();
    assert_ne!(h, ReplaceOption::new(b"WORLD").hash(), "distinct repl -> distinct hash");
}

// ----------------------------------------------------------------------------
// r03: the match seat (cc:108 + cc:113) — sized by instance_max, null-filled.
// ----------------------------------------------------------------------------
#[test]
fn r03_match_seat() {
    let g = ground();
    assert!(g.contains("const uint8_t** match;"), "match member cc:108");
    assert!(
        g.contains("ThreadConfig::get_instance_max()"),
        "instance_max sizing cc:113"
    );
    assert!(g.contains("match[i] = nullptr;"), "null-fill cc:115");
    // fresh option: pending() == false (the null-fill seat).
    let opt = ReplaceOption::new(b"X");
    assert!(!opt.pending(), "fresh match seat is null -> !pending");
    assert!(opt.pos().is_none(), "fresh pos() is None");
}

// ----------------------------------------------------------------------------
// r04: store/pending/pos (cc:97-:104) — the per-instance seat cycle.
// ----------------------------------------------------------------------------
#[test]
fn r04_store_pending_pos() {
    let g = ground();
    assert!(g.contains("void store(const uint8_t* at)"), "store cc:97");
    assert!(g.contains("bool pending()"), "pending cc:100");
    assert!(g.contains("const uint8_t* pos()"), "pos cc:103");
    let mut opt = ReplaceOption::new(b"X");
    // store a non-null offset -> pending true, pos Some.
    opt.store(Some(42));
    assert!(opt.pending(), "stored non-null -> pending");
    assert_eq!(opt.pos(), Some(42), "pos returns the stored offset");
    // store nullptr -> pending false, pos None.
    opt.store(None);
    assert!(!opt.pending(), "stored null -> !pending");
    assert!(opt.pos().is_none(), "pos None after null store");
}

// ----------------------------------------------------------------------------
// r05: get_cursor_type -> CAT_READ (cc:88-:89) — the SECOND landed CAT_READ.
// ----------------------------------------------------------------------------
#[test]
fn r05_get_cursor_type() {
    let g = ground();
    assert!(g.contains("return CAT_READ;"), "CAT_READ cc:89");
    let opt = ReplaceOption::new(b"X");
    use snort3::framework::ips_option::CursorActionType;
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead);
}

// ----------------------------------------------------------------------------
// r06: is_agent (cc:91-:92) — THE ONLY landed body, literal TRUE.
// ----------------------------------------------------------------------------
#[test]
fn r06_is_agent() {
    let g = ground();
    assert!(g.contains("bool is_agent() override"), "is_agent cc:91");
    assert!(g.contains("{ return true; }"), "is_agent true cc:92");
    let opt = ReplaceOption::new(b"X");
    assert!(opt.is_agent(), "is_agent returns literal true");
}

// ----------------------------------------------------------------------------
// r07: is_relative (cc:94-:95) — the THIRD landed body, literal TRUE.
// ----------------------------------------------------------------------------
#[test]
fn r07_is_relative() {
    let g = ground();
    assert!(g.contains("bool is_relative() override"), "is_relative cc:94");
    assert!(g.contains("{ return true; }"), "is_relative true cc:95");
    let opt = ReplaceOption::new(b"X");
    assert!(opt.is_relative(), "is_relative returns literal true");
}

// ----------------------------------------------------------------------------
// r08: hash (cc:127-:139) — the string-repl hash, deterministic + distinct.
// ----------------------------------------------------------------------------
#[test]
fn r08_hash_string_seat() {
    let g = ground();
    assert!(g.contains("uint32_t a = IpsOption::hash();"), "hash a seed cc:128");
    assert!(g.contains("uint32_t b = repl.size();"), "hash b seed cc:129");
    assert!(g.contains("mix_str(a,b,c,repl.c_str());"), "mix_str cc:133");
    let a = ReplaceOption::new(b"ABC");
    let b = ReplaceOption::new(b"ABC");
    let c = ReplaceOption::new(b"ABD");
    assert_eq!(a.hash(), b.hash(), "same repl -> same hash");
    assert_ne!(a.hash(), c.hash(), "distinct repl -> distinct hash");
}

// ----------------------------------------------------------------------------
// r09: option_eq (cc:141-:151) — base name gate + repl equality.
// ----------------------------------------------------------------------------
#[test]
fn r09_option_eq() {
    let g = ground();
    assert!(g.contains("!IpsOption::operator==(ips)"), "base name gate cc:143");
    assert!(g.contains("repl != rhs.repl"), "repl equality cc:147");
    let a = ReplaceOption::new(b"ABC");
    let base = IpsOption::new(REPLACE_S_NAME, OptionType::Other);
    // the base name gate passes for a same-name base.
    assert!(a.option_eq(&base), "same-name base passes the name gate");
    // a different-name base fails the gate.
    let other = IpsOption::new("content", OptionType::Other);
    assert!(!a.option_eq(&other), "different-name base fails the name gate");
}

// ----------------------------------------------------------------------------
// r10: eval gates (cc:153-:172) — the pos<size gate + pkt_data gate.
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_presence_seat() {
    let g = ground();
    assert!(g.contains("EvalStatus ReplaceOption::eval(Cursor& c, Packet* p)"), "eval sig cc:153");
    assert!(g.contains("c.get_pos() < repl.size()"), "pos gate cc:163");
    assert!(g.contains("c.is(\"pkt_data\")"), "pkt_data gate cc:160");
    let opt = ReplaceOption::new(b"HEALTH");
    let mut c = Cursor::default();
    // no pkt_data buffer -> !c.is("pkt_data") -> NO_MATCH.
    assert_eq!(opt.eval(&mut c, &()), EvalStatus::NoMatch, "no pkt_data -> NoMatch");
    // pkt_data set but pos < repl.size() -> NO_MATCH.
    let mut c2 = Cursor::default();
    c2.set("pkt_data", b"ABCDEFGH", false);
    c2.set_pos(2); // pos 2 < repl len 6
    assert_eq!(opt.eval(&mut c2, &()), EvalStatus::NoMatch, "pos<size -> NoMatch");
}

// ----------------------------------------------------------------------------
// r11: replace_parse (cc:41-:50) — the byte-code parse.
// ----------------------------------------------------------------------------
#[test]
fn r11_replace_parse() {
    let g = ground();
    assert!(g.contains("static void replace_parse(const char* args, string& s)"), "replace_parse cc:41");
    assert!(g.contains("parse_byte_code(args, negated, s)"), "parse_byte_code cc:44");
    // replace_parse rides the LANDED parse_byte_code. NOTE the ground state
    // machine (parse_utils.cc cc:62-:84): a bare literal (state 0) FAILS —
    // only a `!`-prefix (state 1) or a leading quote (state 2) reaches the
    // literal push. So the valid byte-code inputs are quoted literals.
    // quoted literal: the out carries the inner bytes.
    let out = replace_parse(b"\"ABC\"");
    assert_eq!(out, b"ABC", "quoted literal rides through");
    // hex byte code. NOTE the hex arm (state 4) is only reachable from state
    // 2, which the ground reaches ONLY via a quote that is BOTH the first
    // byte AND the last byte (cc:71 `c == '"' and in[len-1] == '"'`). The
    // quote arm decrements len (cc:72 `--len`), so the trailing quote is
    // consumed as the state-2 terminator and the hex runs to the new end.
    // Ground shape: "|41| -> 'A' (0x41).
    let out2 = replace_parse(b"\"|41|\"");
    assert_eq!(out2, b"A", "hex |41| folds to 'A'");
    // negated quoted literal: the negate leg (cc:47-:49 ParseError cite)
    // still carries the parsed bytes.
    let out3 = replace_parse(b"!\"AB\"");
    assert_eq!(out3, b"AB", "negated quoted literal carries bytes");
    // invalid byte code (bare literal, no ! / quote): the repl is empty
    // (the ground `s` untouched, ok=false).
    let out4 = replace_parse(b"ABC");
    assert!(out4.is_empty(), "bare literal -> invalid -> empty repl");
}

// ----------------------------------------------------------------------------
// r12: replace_ok (cc:52-:66) — the inline + DAQ gate, false default.
// ----------------------------------------------------------------------------
#[test]
fn r12_replace_ok() {
    let g = ground();
    assert!(g.contains("static bool replace_ok(const SnortConfig* sc)"), "replace_ok cc:52");
    assert!(g.contains("sc->ips_inline_mode() and SFDAQ::can_replace()"), "gate cc:54");
    assert!(g.contains("WARNING: replace requires inline mode and DAQ with replace capability"), "warn cc:62");
    // no inline + no DAQ -> false (the default verdict).
    let sc = SnortConfig::default();
    assert!(!replace_ok(Some(&sc), None), "no inline + no daq -> false");
    // no config at all -> false.
    assert!(!replace_ok(None, None), "no config -> false");
}

// ----------------------------------------------------------------------------
// r13: module ctor (cc:210) + begin clears the repl seat (cc:226-:230).
// ----------------------------------------------------------------------------
#[test]
fn r13_module_ctor_begin() {
    let g = ground();
    assert!(g.contains("ReplModule() : Module(s_name, s_help, s_params)"), "module ctor cc:210");
    assert!(g.contains("data.clear();"), "begin clear cc:228");
    let mut m = ReplModule::new();
    assert_eq!(m.base().get_name().unwrap_or(""), "replace", "module name");
    // seed the repl seat, then begin() clears it.
    m.data = b"SEED".to_vec();
    assert!(m.begin("", 0), "begin returns true");
    assert!(m.data.is_empty(), "begin clears the repl seat");
}

// ----------------------------------------------------------------------------
// r14: module set (cc:232-:237) — rides replace_parse into the data seat.
// ----------------------------------------------------------------------------
#[test]
fn r14_module_set() {
    let g = ground();
    assert!(g.contains("replace_parse(v.get_string(), data);"), "set rides replace_parse cc:234");
    let mut m = ReplModule::new();
    let mut v = Value::from_str("\"|42|\"");
    assert!(m.set("~", &mut v), "set returns true");
    assert_eq!(m.data, b"B", "set folds |42| to 0x42 == 'B'");
}

// ----------------------------------------------------------------------------
// r15: mod_ctor / mod_dtor (cc:243-:251) + replace_ctor/replace_dtor
// (cc:253-:262).
// ----------------------------------------------------------------------------
#[test]
fn r15_ctors_dtors() {
    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"), "mod_ctor cc:243");
    assert!(g.contains("static void mod_dtor(Module* m)"), "mod_dtor cc:248");
    assert!(g.contains("static IpsOption* replace_ctor(Module* p, IpsInfo&)"), "replace_ctor cc:253");
    assert!(g.contains("return new ReplaceOption(m->data);"), "ctor copies data cc:256");
    // mod_ctor produces a module; replace_ctor copies its repl seat.
    let m = mod_ctor();
    let opt = replace_ctor(&m);
    assert_eq!(opt.hash(), ReplaceOption::new(b"").hash(), "empty repl ctor hash");
    // a module with a seeded repl -> the option carries it.
    let mut m2 = ReplModule::new();
    m2.data = b"XYZ".to_vec();
    let opt2 = replace_ctor(&m2);
    assert_eq!(opt2.hash(), ReplaceOption::new(b"XYZ").hash(), "seeded repl rides the ctor");
    // the dtor faces are presence seats (the record dtor=true slot).
    mod_dtor(m);
    replace_dtor(opt);
}

// ----------------------------------------------------------------------------
// r16: the api record (cc:264-:287) + export table (cc:289-:297).
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("static const IpsApi replace_api"), "replace_api cc:264");
    assert!(g.contains("OPT_TYPE_DETECTION"), "opt_type cc:278");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:271");
    assert!(g.contains("ips_replace[]"), "export cc:294");
    // the landed record mirrors the ground seat values.
    use snort3::framework::ips_option::RuleOptType;
    assert_eq!(REPLACE_API.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(REPLACE_API.max_per_rule, 0);
    assert_eq!(REPLACE_API.protos, 0);
    assert!(REPLACE_API.ctor);
    assert!(REPLACE_API.dtor);
    assert_eq!(REPLACE_API.name, "replace");
    // the export table carries the single entry.
    assert_eq!(REPLACE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(REPLACE_API_TABLE[0], &REPLACE_API));
}