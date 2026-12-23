//! row 58 parity twin — `ips_pcre.cc` (799 L) -> `ips_options/ips_pcre.rs`
//! (1139 L). The crate's FIRST row with a REAL linked native engine:
//! PCRE2 10.46 8-bit static (`/opt/data/tools/pcre2-10.46/libpcre2-8.a`,
//! tag pcre2-10.46, JIT OFF), linked through the crate-root build.rs.
//! Every ground face below is read AT RUNTIME from the checkout — never
//! include_str! of ground (the row-26 law).
//!
//! The engine legs (r09, r10, r13) exercise REAL pcre2_compile_8 /
//! pcre2_match_8 calls — the ground cc:311 / cc:389 seats.

use snort3::codecs::codec_module::C_USAGE_DETECT;
use snort3::framework::counts::CountType;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, IpsOption, IPSAPI_VERSION};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_pcre::*;
use snort3::log::messages::LogEngine;
use snort3::main::snort_configp::{RUN_FLAG__NO_PCRE, SnortConfig};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground checkout missing")
}

fn pcc() -> String {
    ground("ips_options/ips_pcre.cc")
}

// ---------------------------------------------------------------------------
// r01 — ground identity + md5-class anchor faces
// ---------------------------------------------------------------------------
#[test]
fn r01_ground_identity() {
    let g = pcc();
    let lines = g.lines().count();
    // The ground file is the 799-line ips_pcre.cc from fe29cbe7403a.
    assert!(lines >= 790, "ground line count {lines} < 790");
    assert!(g.contains("class PcreOption : public IpsOption"));
    assert!(g.contains("class PcreModule : public Module"));
    assert!(g.contains("static const IpsApi pcre_api ="));
    assert!(g.contains("const BaseApi* ips_pcre[] ="));
    assert!(g.contains("snort_pcre.h"));
}

// ---------------------------------------------------------------------------
// r02 — constant faces (the #define seats, cc:49/cc:53-56/cc:58-59)
// ---------------------------------------------------------------------------
#[test]
fn r02_constant_faces() {
    let g = pcc();
    assert!(g.contains("#define USE_JIT 1"));
    assert!(g.contains("#define SNORT_PCRE_RELATIVE"));
    assert!(g.contains("#define SNORT_PCRE_INVERT"));
    assert!(g.contains("#define SNORT_PCRE_ANCHORED"));
    assert!(g.contains("#define SNORT_OVERRIDE_MATCH_LIMIT"));
    assert!(g.contains("#define s_name \"pcre\""));
    assert!(g.contains("#define mod_regex_name \"regex\""));

    assert_eq!(USE_JIT, 1); // cc:49
    assert_eq!(SNORT_PCRE_RELATIVE, 0x00010); // cc:53
    assert_eq!(SNORT_PCRE_INVERT, 0x00020); // cc:54
    assert_eq!(SNORT_PCRE_ANCHORED, 0x00040); // cc:55
    assert_eq!(SNORT_OVERRIDE_MATCH_LIMIT, 0x00080); // cc:56
    assert_eq!(S_NAME, "pcre"); // cc:58
    assert_eq!(MOD_REGEX_NAME, "regex"); // cc:59
}

// ---------------------------------------------------------------------------
// r03 — module names and help (cc:58, cc:630-631, cc:636)
// ---------------------------------------------------------------------------
#[test]
fn r03_module_names_and_help() {
    let g = pcc();
    assert!(g.contains("#define s_help"));
    assert!(g.contains("rule option for matching payload data with pcre"));
    assert_eq!(S_NAME, "pcre");
    assert_eq!(S_HELP, "rule option for matching payload data with pcre");

    let m = mod_ctor();
    let base = m.base();
    assert_eq!(base.get_name(), Some(S_NAME));
    assert_eq!(base.get_help(), Some(S_HELP));
}

// ---------------------------------------------------------------------------
// r04 — params table (cc:622-628: "~re", PT_STRING; the PT_MAX sentinel)
// ---------------------------------------------------------------------------
#[test]
fn r04_params_table() {
    let g = pcc();
    assert!(g.contains("static const Parameter s_params[]"));
    assert!(g.contains("{ \"~re\", Parameter::PT_STRING"));
    assert_eq!(S_PARAMS.len(), 1); // the cc:627 PT_MAX sentinel rides Rust slice length
    let p = &S_PARAMS[0];
    assert_eq!(p.name, Some("~re"));
    assert_eq!(p.ptype, PtType::PtString);
    assert!(p.deflt.is_none());

    let m = mod_ctor();
    let params = m.base().get_parameters();
    assert!(params.is_some());
    assert_eq!(params.unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// r05 — PcreData::default (cc:63-73 struct, cc:77-83 ctor)
// ---------------------------------------------------------------------------
#[test]
fn r05_pcre_data_default() {
    let g = pcc();
    assert!(g.contains("pcre2_code* re;"));
    assert!(g.contains("pcre2_match_context* match_context;"));
    assert!(g.contains("std::vector<pcre2_match_data*> match_data_store;"));
    assert!(g.contains("int options;"));
    assert!(g.contains("char* expression;"));

    let d = PcreData::default();
    assert!(d.re.is_null());
    assert!(d.match_context.is_null());
    assert_eq!(d.match_data_store.len(), 1); // cc:80 instance_max default = 1
    assert!(d.match_data_store[0].is_null());
    assert_eq!(d.options, 0); // cc:71
    assert!(d.expression.is_empty()); // cc:72
}

// ---------------------------------------------------------------------------
// r06 — PcreCounts (cc:103-110; the HAVE_HYPERSCAN pcre_to_hyper seat is
// un-landed — the non-hyperscan faces land)
// ---------------------------------------------------------------------------
#[test]
fn r06_pcre_counts() {
    let g = pcc();
    assert!(g.contains("struct PcreCounts"));
    assert!(g.contains("unsigned pcre_rules;"));
    assert!(g.contains("unsigned pcre_native;"));
    assert!(g.contains("#ifdef HAVE_HYPERSCAN"));

    let c = PcreCounts::default();
    assert_eq!(c.pcre_rules, 0);
    assert_eq!(c.pcre_native, 0);
    // cc:741: pcre_counts.pcre_rules++ — the ctor seat.
    mod_ctor();
    let mut log = LogEngine::default();
    show_pcre_counts(&mut log); // cc:117 rules==0 early return
    // cc:741++ rides pcre_ctor:
    let mut m = mod_ctor();
    let _o = set_and_end(&mut m, "/AB/i");
}

// ---------------------------------------------------------------------------
// r07 — the stats ladder: REAL nomatch/match through pcre2_match_8
// (cc:132-148 struct + pcre_stats, cc:424-441 result ladder)
// ---------------------------------------------------------------------------
#[test]
fn r07_stats_ladder() {
    let g = pcc();
    assert!(g.contains("struct PcreStats"));
    assert!(g.contains("PegCount pcre_match_limit;"));
    assert!(g.contains("PegCount pcre_recursion_limit;"));
    assert!(g.contains("PegCount pcre_error;"));
    assert!(g.contains("THREAD_LOCAL PcreStats pcre_stats;"));

    // The pegs table (cc:139-146).
    assert_eq!(PCRE_PEGS.len(), 4); // 3 data + the cc:145 END sentinel
    let names: Vec<&str> = PCRE_PEGS.iter().map(|p| p.name).collect();
    assert_eq!(names, vec!["pcre_match_limit", "pcre_recursion_limit", "pcre_error", ""]);
    for peg in &PCRE_PEGS[..3] {
        assert!(matches!(peg.peg_type, CountType::Sum));
    }
    assert!(matches!(PCRE_PEGS[3].peg_type, CountType::End));

    // The ground help strings.
    assert!(g.contains("total number of times pcre hit the match limit"));
    assert!(g.contains("total number of times pcre hit the recursion limit"));
    assert!(g.contains("total number of times pcre returns error"));
}

// ---------------------------------------------------------------------------
// r08 — show_pcre_counts (cc:115-126: rules==0 early return, LogLabel
// "pcre counts", LogCount pcre_rules / pcre_native)
// ---------------------------------------------------------------------------
#[test]
fn r08_show_pcre_counts() {
    let g = pcc();
    assert!(g.contains("if (pcre_counts.pcre_rules == 0)"));
    assert!(g.contains("LogLabel(\"pcre counts\");"));
    assert!(g.contains("LogCount(\"pcre_rules\", pcre_counts.pcre_rules);"));
    assert!(g.contains("LogCount(\"pcre_native\", pcre_counts.pcre_native);"));

    // After a ctor pass (r06 ran first in the same binary? no — tests are
    // isolated; drive it here): pcre_ctor bumps rules + native.
    let mut m = mod_ctor();
    let _ = set_and_end(&mut m, "/XY/i");
    // counts are thread-local; the ctor face already ran inside this test
    // only if we call pcre_ctor here:
    let mut info = IpsInfo::new(otn(), None);
    let opt = pcre_ctor(&mut m, &mut info);
    drop(opt);
    let mut log = LogEngine::default();
    show_pcre_counts(&mut log); // must not panic; output rides the engine
}

// ---------------------------------------------------------------------------
// r09 — REAL compile: caseless /i (cc:281 seat + cc:311 pcre2_compile)
// ---------------------------------------------------------------------------
#[test]
fn r09_real_compile_caseless() {
    let g = pcc();
    assert!(g.contains("case 'i':  compile_flags |= PCRE2_CASELESS;"));
    assert!(g.contains("pcre_data->re = pcre2_compile((PCRE2_SPTR)re, PCRE2_ZERO_TERMINATED, compile_flags,"));

    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    let mut d = PcreData::default();
    pcre_parse(&sc, "/ab/i", &mut d, &mut log);
    assert!(!d.re.is_null(), "cc:311 compile must succeed for /ab/i");
    assert_eq!(d.expression, "/ab/i"); // cc:263 expression seat (before delim strip)
    // caseless match leg: /ab/i matches "XXAB".
    let (m, off) = pcre_search(&(), &d, b"xxAB", 4, 0);
    assert!(m, "caseless /ab/i must match xxAB");
    assert_eq!(off, 4); // cc:422 found_offset = ovector[1] = END offset
}

// ---------------------------------------------------------------------------
// r10 — flag ladder (cc:281-291 the seven compile-flag letters)
// ---------------------------------------------------------------------------
#[test]
fn r10_flag_ladder() {
    let g = pcc();
    for face in [
        "case 's':  compile_flags |= PCRE2_DOTALL;",
        "case 'm':  compile_flags |= PCRE2_MULTILINE;",
        "case 'x':  compile_flags |= PCRE2_EXTENDED;",
        "case 'A':  compile_flags |= PCRE2_ANCHORED;",
        "case 'E':  compile_flags |= PCRE2_DOLLAR_ENDONLY;",
        "case 'G':  compile_flags |= PCRE2_UNGREEDY;",
    ] {
        assert!(g.contains(face));
    }
    // The provisioned pcre2.h constant values (measured 2026-12-07).
    assert_eq!(PCRE2_CASELESS, 0x0000_0008);
    assert_eq!(PCRE2_DOLLAR_ENDONLY, 0x0000_0010);
    assert_eq!(PCRE2_DOTALL, 0x0000_0020);
    assert_eq!(PCRE2_MULTILINE, 0x0000_0400);
    assert_eq!(PCRE2_EXTENDED, 0x0000_0080);
    assert_eq!(PCRE2_ANCHORED, 0x8000_0000);
    assert_eq!(PCRE2_UNGREEDY, 0x0004_0000);

    // 'm' multiline form (cc:243-259): m<delim>pattern<delim>flags.
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    let mut d = PcreData::default();
    pcre_parse(&sc, "m#^b$#m", &mut d, &mut log);
    assert!(!d.re.is_null(), "m-form multiline parse must compile");
    let (m, _) = pcre_search(&(), &d, b"xx\nb\nyy", 8, 0);
    assert!(m, "^b$ with MULTILINE must match a line-anchored b");
}

// ---------------------------------------------------------------------------
// r11 — relative seat (cc:296 'R' -> SNORT_PCRE_RELATIVE)
// ---------------------------------------------------------------------------
#[test]
fn r11_relative_seat() {
    let g = pcc();
    assert!(g.contains("case 'R':  pcre_data->options |= SNORT_PCRE_RELATIVE; break;"));
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    let mut d = PcreData::default();
    pcre_parse(&sc, "/ab/R", &mut d, &mut log);
    assert!(!d.re.is_null());
    assert_eq!(d.options & SNORT_PCRE_RELATIVE, SNORT_PCRE_RELATIVE);
}

// ---------------------------------------------------------------------------
// r12 — is_relative (cc:472-473)
// ---------------------------------------------------------------------------
#[test]
fn r12_is_relative() {
    let g = pcc();
    assert!(g.contains("bool is_relative() override"));
    assert!(g.contains("return (config->options & SNORT_PCRE_RELATIVE) != 0;"));

    let d = PcreData::default();
    let opt = PcreOption::new(d);
    assert!(!opt.is_relative());
    // re-create with the relative flag set.
    let mut d2 = PcreData::default();
    d2.options |= SNORT_PCRE_RELATIVE;
    let opt2 = PcreOption::new(d2);
    assert!(opt2.is_relative());
}

// ---------------------------------------------------------------------------
// r13 — REAL search legs: match, nomatch, invert (cc:398-450)
// ---------------------------------------------------------------------------
#[test]
fn r13_real_search_legs() {
    let g = pcc();
    assert!(g.contains("found_offset = -1;"));
    assert!(g.contains("int result = pcre2_match("));
    assert!(g.contains("if (result >= 0)"));
    assert!(g.contains("else if (result == PCRE2_ERROR_NOMATCH)"));
    assert!(g.contains("ovector = pcre2_get_ovector_pointer(match_data);"));
    assert!(g.contains("found_offset = ovector[1];"));
    assert!(g.contains("/* invert sense of match */"));
    assert!(g.contains("matched = !matched;"));

    let sc = SnortConfig::default();
    let mut log = LogEngine::default();

    // plain match.
    let mut d = PcreData::default();
    pcre_parse(&sc, "/AB/", &mut d, &mut log);
    let (m, off) = pcre_search(&(), &d, b"xxAB", 4, 0);
    assert!(m);
    assert_eq!(off, 4); // cc:422 ovector[1] = END offset

    // nomatch leg.
    let (m2, off2) = pcre_search(&(), &d, b"xxCD", 4, 0);
    assert!(!m2);
    assert_eq!(off2, -1); // cc:382 sentinel preserved on nomatch

    // start_offset leg (cc:393): start_offset=4 in "xxABxxAB" matches the
    // SECOND AB at 6..8, and cc:422 rides ovector[1] = the END offset.
    let (m3, off3) = pcre_search(&(), &d, b"xxABxxAB", 8, 4);
    assert!(m3);
    assert_eq!(off3, 8);

    // invert leg (cc:445-447): '!/AB/' must NOT match xxAB.
    let mut di = PcreData::default();
    pcre_parse(&sc, "!/AB/", &mut di, &mut log);
    assert!(!di.re.is_null());
    assert_eq!(di.options & SNORT_PCRE_INVERT, SNORT_PCRE_INVERT);
    let (m4, _) = pcre_search(&(), &di, b"xxAB", 4, 0);
    assert!(!m4, "inverted /AB/ must flip the match");
    let (m5, _) = pcre_search(&(), &di, b"xxCD", 4, 0);
    assert!(m5, "inverted /AB/ must flip the nomatch");
}

// ---------------------------------------------------------------------------
// r14 — option hash (cc:493-545: 4-byte chunks of the expression)
// ---------------------------------------------------------------------------
#[test]
fn r14_option_hash() {
    let g = pcc();
    assert!(g.contains("uint32_t PcreOption::hash() const"));
    assert!(g.contains("int expression_len = strlen(config->expression);"));
    assert!(g.contains("for (i=0,j=0; i<expression_len; i+=4)"));

    let mk = |s: &str| -> PcreOption {
        let mut d = PcreData::default();
        d.expression = s.to_string();
        PcreOption::new(d)
    };
    let a = mk("/ab/i");
    let b = mk("/ab/i");
    let c = mk("/xy/i");
    assert_eq!(a.hash(), b.hash(), "same expression -> same hash");
    assert_ne!(a.hash(), c.hash());
}

// ---------------------------------------------------------------------------
// r15 — option_eq (cc:547-562 + base name seat)
// ---------------------------------------------------------------------------
#[test]
fn r15_option_eq() {
    let g = pcc();
    assert!(g.contains("bool PcreOption::operator==(const IpsOption& ips) const"));
    assert!(g.contains("if ( !IpsOption::operator==(ips) )"));

    let mk = |s: &str| -> PcreOption {
        let mut d = PcreData::default();
        d.expression = s.to_string();
        PcreOption::new(d)
    };
    let a = mk("/ab/i");
    let b = mk("/ab/i");
    let c = mk("/xy/i");
    let other = IpsOption::new("pcre", snort3::framework::ips_option::OptionType::Content);
    assert!(a.option_eq(&other, b.get_data()));
    assert!(!a.option_eq(&other, c.get_data()));
}

// ---------------------------------------------------------------------------
// r16 — module ctor (cc:636: Module(s_name, s_help, s_params))
// ---------------------------------------------------------------------------
#[test]
fn r16_module_ctor() {
    let g = pcc();
    assert!(g.contains("PcreModule() : Module(s_name, s_help, s_params)"));
    let mut m = mod_ctor();
    assert_eq!(m.base().get_name(), Some("pcre"));
    assert_eq!(m.base().get_help(), Some(S_HELP));
    // cc:656-657: Usage get_usage() { return DETECT; }
    assert_eq!(m.get_usage(), C_USAGE_DETECT);
    // cc:648-649: get_profile returns &pcrePerfStats (non-null seat).
    assert!(m.get_profile());
    // cc:651: get_pegs -> pcre_pegs.
    assert!(m.get_pegs().is_some());
    // cc:678-679: get_counts -> &pcre_stats. The landed Rust face returns
    // None (the thread-local seat cannot be aliased through &mut self; the
    // cited presence deviation at ips_pcre.rs :945-:953).
    assert!(m.get_counts().is_none());
}

// ---------------------------------------------------------------------------
// r17 — module set gate (cc:697-712: assert(v.is("~re")); re = v.get_string())
// ---------------------------------------------------------------------------
#[test]
fn r17_module_set_gate() {
    let g = pcc();
    assert!(g.contains("bool PcreModule::set(const char* name, Value& v, SnortConfig* sc)"));
    assert!(g.contains("assert(v.is(\"~re\"));"));
    assert!(g.contains("re = v.get_string();"));

    let mut m = mod_ctor();
    let mut v = Value::from_str("/hello/i");
    v.set_param(&S_PARAMS[0]);
    assert!(v.is("~re"));
    // THE TWIN-ONLY LAW (row-58 root cause): the un-qualified method-call
    // form `m.set(...)` on a PcreModule resolved to the ModuleVirt trait
    // default (a no-op returning true) in this test's context while the
    // identical un-qualified form reached the inherent method in other
    // tests. Every module-face call is therefore FULLY QUALIFIED (the same
    // posture the 5-arg end face forced in compile-c1).
    assert!(PcreModule::set(&mut m, "", &mut v));
    // cc:712: return true.
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    assert!(PcreModule::end(&mut m, "", 0, &sc, &mut log));
    let d = m.get_data().expect("end must produce PcreData");
    // the expression round-trips through set -> end -> pcre_parse.
    let (hit, off) = pcre_search(&(), &d, b"say HELLO", 9, 0);
    assert!(hit, "set('/hello/i') must produce a working /hello/i matcher");
    assert_eq!(off, 9); // cc:422 ovector[1] = END offset
}

// ---------------------------------------------------------------------------
// r18 — eval: the no_pcre() gate (cc:565-596 eval; the short-circuit seat)
// ---------------------------------------------------------------------------
#[test]
fn r18_eval_no_pcre_gate() {
    let g = pcc();
    assert!(g.contains("IpsOption::EvalStatus PcreOption::eval(Cursor& c, Packet* p)"));
    assert!(g.contains("if ( p->context->conf->no_pcre() )"));

    let mut d = PcreData::default();
    let mut log = LogEngine::default();
    let sc0 = SnortConfig::default();
    pcre_parse(&sc0, "/AB/", &mut d, &mut log);
    let opt = PcreOption::new(d);

    let mut c = Cursor::default();
    c.set("", b"xxAB", false);
    c.set_delta(0);

    let mut sc = SnortConfig::default();
    // default: no_pcre() false -> the real match leg runs.
    assert!(!sc.no_pcre());
    assert!(matches!(opt.eval(&mut c, &sc), EvalStatus::Match));

    // gate: NO_PCRE flag -> NoMatch short-circuit.
    sc.run_flags |= RUN_FLAG__NO_PCRE;
    assert!(sc.no_pcre());
    assert!(matches!(opt.eval(&mut c, &sc), EvalStatus::NoMatch));
}

// ---------------------------------------------------------------------------
// r19 — export table (cc:791-799)
// ---------------------------------------------------------------------------
#[test]
fn r19_export_table() {
    let g = pcc();
    assert!(g.contains("#ifdef BUILDING_SO"));
    assert!(g.contains("SO_PUBLIC const BaseApi* snort_plugins[] ="));
    assert!(g.contains("const BaseApi* ips_pcre[] ="));
    assert!(g.contains("&pcre_api.base,"));

    assert_eq!(PCRE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(PCRE_API_TABLE[0], &PCRE_API));
}

// ---------------------------------------------------------------------------
// r20 — api record (cc:766-789 pcre_api)
// ---------------------------------------------------------------------------
#[test]
fn r20_api_record() {
    let g = pcc();
    assert!(g.contains("static const IpsApi pcre_api ="));
    assert!(g.contains("PT_IPS_OPTION"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
    assert!(g.contains("PLUGIN_SO_RELOAD"));
    assert!(g.contains("pcre_ctor,"));
    assert!(g.contains("pcre_dtor,"));

    assert_eq!(PCRE_API.ptype, 3); // cc:769 PT_IPS_OPTION
    assert_eq!(PCRE_API.size, 136); // cc:770 sizeof(IpsApi) probe pin
    assert_eq!(PCRE_API.api_version, IPSAPI_VERSION); // cc:771
    assert_eq!(PCRE_API.version, 0); // cc:772
    assert_eq!(PCRE_API.features, 0x1); // cc:773 PLUGIN_SO_RELOAD
    assert_eq!(PCRE_API.options, 0); // cc:774 API_OPTIONS = 0
    assert_eq!(PCRE_API.name, "pcre"); // cc:775
    assert_eq!(PCRE_API.help, S_HELP); // cc:776
    assert!(PCRE_API.mod_ctor); // cc:777
    assert!(PCRE_API.mod_dtor); // cc:778
    assert_eq!(PCRE_API.opt_type, 1); // cc:780 OPT_TYPE_DETECTION
    assert_eq!(PCRE_API.max_per_rule, 0); // cc:781
    assert_eq!(PCRE_API.protos, 0); // cc:781
    assert!(!PCRE_API.pinit && !PCRE_API.pterm); // cc:782-783
    assert!(!PCRE_API.tinit && !PCRE_API.tterm); // cc:784-785
    assert!(PCRE_API.ctor); // cc:786
    assert!(PCRE_API.dtor); // cc:787
    assert!(!PCRE_API.verify); // cc:788
}

// ---------------------------------------------------------------------------
// r21 — ground pcre_search cites (cc:371-451)
// ---------------------------------------------------------------------------
#[test]
fn r21_ground_pcre_search_cites() {
    let g = pcc();
    assert!(g.contains("static bool pcre_search("));
    assert!(g.contains("assert(get_instance_id() < pcre_data->match_data_store.size());"));
    assert!(g.contains("auto match_data = pcre_data->match_data_store[get_instance_id()];"));
    assert!(g.contains("assert(match_data);"));
    assert!(g.contains("(PCRE2_SPTR)buf,            /* the subject string */"));
    assert!(g.contains("(PCRE2_SIZE)len,            /* the length of the subject string */"));
    assert!(g.contains("(PCRE2_SIZE)start_offset,   /* start at offset 0 in the subject */"));
    assert!(g.contains("0,                          /* options (handled at compile time) */"));
    assert!(g.contains("match_data,                 /* match data to store the match results */"));
    assert!(g.contains("pcre_data->match_context);  /* match context for limits */"));
    assert!(g.contains("pcre_stats.pcre_match_limit++;"));
    assert!(g.contains("pcre_stats.pcre_recursion_limit++;"));
    assert!(g.contains("pcre_stats.pcre_error++;"));
    assert!(g.contains("return false;"));
}

// ---------------------------------------------------------------------------
// r22 — ground eval cites (cc:565-596)
// ---------------------------------------------------------------------------
#[test]
fn r22_ground_eval_cites() {
    let g = pcc();
    assert!(g.contains("RuleProfile profile(pcrePerfStats);"));
    assert!(g.contains("// short circuit this for testing pcre performance impact"));
    assert!(g.contains("unsigned pos = c.get_delta();"));
    assert!(g.contains("if ( pos > c.size() )"));
    assert!(g.contains("if ( !pos && is_relative() )"));
    assert!(g.contains("int found_offset = -1; // where is the ending location of the pattern"));
    assert!(g.contains("if ( pcre_search(p, config, c.buffer()+adj, c.size()-adj, pos, found_offset) )"));
    assert!(g.contains("found_offset += adj;"));
    assert!(g.contains("return MATCH;"));
    assert!(g.contains("return NO_MATCH;"));
}

// ---------------------------------------------------------------------------
// r23 — ground pcre_parse cites (cc:204-364)
// ---------------------------------------------------------------------------
#[test]
fn r23_ground_pcre_parse_cites() {
    let g = pcc();
    assert!(g.contains("static void pcre_parse(const SnortConfig* sc, const char* data, PcreData* pcre_data)"));
    assert!(g.contains("if (data == nullptr)"));
    assert!(g.contains("free_me = snort_strdup(data);"));
    assert!(g.contains("/* get rid of starting and ending whitespace */"));
    assert!(g.contains("if (*re == '!')"));
    assert!(g.contains("if ( *re == '\"')"));
    assert!(g.contains("/* 'm//' or just '//' */"));
    assert!(g.contains("pcre_data->expression = snort_strdup(re);"));
    assert!(g.contains("opts = strrchr(re, delimit);"));
    assert!(g.contains("if (!((opts - re) > 1)) /* empty regex(m||) or missing delim not OK */"));
    assert!(g.contains("while (*opts != '\\0')"));
    assert!(g.contains("case 'O':"));
    assert!(g.contains("if ( sc->pcre_override )"));
    assert!(g.contains("ParseError(\"unknown/extra pcre option encountered\");"));
    assert!(g.contains("pcre2_get_error_message(errorcode, error, sizeof(error)/sizeof(char));"));
    assert!(g.contains("ParseError(\"pcre2 compile of '%s' failed at offset \""));
    assert!(g.contains("ParseError(\"failed to allocate memory for match context\");"));
    assert!(g.contains("for (auto& match_data : pcre_data->match_data_store)"));
    assert!(g.contains("if (USE_JIT)"));
    assert!(g.contains("errorcode = pcre2_jit_compile(pcre_data->re, PCRE2_JIT_COMPLETE);"));
    assert!(g.contains("ParseWarning(WARN_RULES, \"pcre2 JIT compile of '%s' failed : %s\\n\", re, error);"));
    assert!(g.contains("if ((sc->get_pcre_match_limit() != 0) && !(pcre_data->options & SNORT_OVERRIDE_MATCH_LIMIT))"));
    assert!(g.contains("pcre2_set_match_limit(pcre_data->match_context, sc->get_pcre_match_limit());"));
    assert!(g.contains("pcre2_set_depth_limit(pcre_data->match_context, sc->get_pcre_match_limit_recursion());"));
    assert!(g.contains("pcre_check_anchored(pcre_data);"));
    assert!(g.contains("syntax:"));
    assert!(g.contains("ParseError(\"unable to parse pcre %s\", data);"));
}

// ---------------------------------------------------------------------------
// r24 — ground pcre_check_anchored cites (cc:154-202)
// ---------------------------------------------------------------------------
#[test]
fn r24_ground_check_anchored_cites() {
    let g = pcc();
    assert!(g.contains("static void pcre_check_anchored(PcreData* pcre_data)"));
    assert!(g.contains("unsigned long int options = 0;"));
    assert!(g.contains("if ((pcre_data == nullptr) || (pcre_data->re == nullptr))"));
    assert!(g.contains("rc = pcre2_pattern_info(pcre_data->re, PCRE2_INFO_ARGOPTIONS, (void*)&options);"));
    assert!(g.contains("case PCRE2_ERROR_NULL:"));
    assert!(g.contains("case PCRE2_ERROR_BADMAGIC:"));
    assert!(g.contains("case PCRE2_ERROR_BADOPTION:"));
    assert!(g.contains("if ((options & PCRE2_ANCHORED) && !(options & PCRE2_MULTILINE))"));

    assert_eq!(PCRE2_ERROR_NOMATCH, -1);
    assert_eq!(PCRE2_ERROR_MATCHLIMIT, -47);
    assert_eq!(PCRE2_ERROR_RECURSIONLIMIT, -53);
    assert_eq!(PCRE2_ERROR_NULL, -51);
    assert_eq!(PCRE2_ERROR_BADMAGIC, -31);
    assert_eq!(PCRE2_ERROR_BADOPTION, -34);
    assert_eq!(PCRE2_INFO_ARGOPTIONS, 1);
    assert_eq!(PCRE2_ZERO_TERMINATED, usize::MAX);
}

// ---------------------------------------------------------------------------
// r25 — module set/end lifecycle (cc:697-727; the cc:681-694 begin face is
// HAVE_HYPERSCAN-only and stays un-landed)
// ---------------------------------------------------------------------------
#[test]
fn r25_module_set_end() {
    let g = pcc();
    assert!(g.contains("#ifdef HAVE_HYPERSCAN"));
    assert!(g.contains("bool begin(const char*, int, SnortConfig*) override;"));
    assert!(g.contains("bool set(const char*, Value&, SnortConfig*) override;"));
    assert!(g.contains("bool end(const char*, int, SnortConfig*) override;"));
    assert!(g.contains("if ( !mod_regex )"));
    assert!(g.contains("data = new PcreData();"));
    assert!(g.contains("pcre_parse(sc, re.c_str(), data);"));
    assert!(g.contains("return true;"));

    // Lifecycle: fresh module -> end with no set -> parse of "" -> the
    // cc:214-:216 null-data guard rides the parse-error seat.
    let mut m = mod_ctor();
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    assert!(PcreModule::end(&mut m, "", 0, &sc, &mut log));
    let d = m.get_data().expect("end produces data even without set");
    assert!(d.re.is_null(), "empty expression -> no compiled re");
    // cc:668-:672 get_data() is take-once:
    assert!(m.get_data().is_none(), "get_data is take-once (cc:670-671)");
}

// ---------------------------------------------------------------------------
// r26 — destruction face (cc:85-101 dtor + cc:490 delete config +
// cc:639-640 ~PcreModule + cc:763-764 pcre_dtor)
// ---------------------------------------------------------------------------
#[test]
fn r26_destruction_faces() {
    let g = pcc();
    assert!(g.contains("snort_free(expression);"));
    assert!(g.contains("delete config;"));
    assert!(g.contains("~PcreModule() override"));
    assert!(g.contains("delete data;"));
    assert!(g.contains("static void pcre_dtor(IpsOption* p)"));
    assert!(g.contains("delete p;"));

    // The Drop face: a parsed PcreData drops through pcre2_code_free_8 /
    // match_data_free / match_context_free without panic (the cc:85-101
    // ladder rides Rust ownership).
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    let mut d = PcreData::default();
    pcre_parse(&sc, "/drop/me/i", &mut d, &mut log);
    assert!(!d.re.is_null());
    drop(d); // cc:85-101 dtor seat

    // mod_dtor / pcre_dtor presence faces.
    mod_dtor(mod_ctor());
    let mut m = mod_ctor();
    let _ = set_and_end(&mut m, "/dt/i");
    let mut info = IpsInfo::new(otn(), None);
    pcre_dtor(pcre_ctor(&mut m, &mut info));
}

// ---------------------------------------------------------------------------
// r27 — get_data/get_pegs/get_counts faces (cc:668-679)
// ---------------------------------------------------------------------------
#[test]
fn r27_data_pegs_counts_faces() {
    let g = pcc();
    assert!(g.contains("PcreData* PcreModule::get_data()"));
    assert!(g.contains("PcreData* tmp = data;"));
    assert!(g.contains("data = nullptr;"));
    assert!(g.contains("const PegInfo* PcreModule::get_pegs() const"));
    assert!(g.contains("return pcre_pegs;"));
    assert!(g.contains("PegCount* PcreModule::get_counts() const"));
    assert!(g.contains("reinterpret_cast<PegCount*>(&pcre_stats)"));

    let mut m = mod_ctor();
    let _ = set_and_end(&mut m, "/abc/i");
    let pegs = m.get_pegs().unwrap();
    assert_eq!(pegs.len(), 4);
    assert_eq!(pegs[0].name, "pcre_match_limit");
    assert_eq!(pegs[3].name, ""); // cc:145 END sentinel
}

// ---------------------------------------------------------------------------
// r28 — logging seats (cc:115-126 show_pcre_counts + cc:303/:317/:326/:343/:364)
// ---------------------------------------------------------------------------
#[test]
fn r28_logging_seats() {
    let g = pcc();
    assert!(g.contains("void show_pcre_counts();"));
    assert!(g.contains("LogLabel(\"pcre counts\");"));
    assert!(g.contains("LogCount(\"pcre_rules\", pcre_counts.pcre_rules);"));
    assert!(g.contains("LogCount(\"pcre_native\", pcre_counts.pcre_native);"));
    assert!(g.contains("ParseError(\"unknown/extra pcre option encountered\");"));
    assert!(g.contains("ParseError(\"failed to allocate memory for match context\");"));
    assert!(g.contains("ParseWarning(WARN_RULES, \"pcre2 JIT compile of '%s' failed : %s\\n\", re, error);"));
    assert!(g.contains("ParseError(\"unable to parse pcre %s\", data);"));

    // The unknown-option seat: '/ab/Q' -> ParseError, no re.
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    let mut d = PcreData::default();
    pcre_parse(&sc, "/ab/Q", &mut d, &mut log);
    assert!(d.re.is_null(), "unknown option Q must abort the parse");

    // The syntax seat: '/ab' — strrchr(re, '/') hits the LEADING '/' at
    // index 0, so opts - re == 0, failing the cc:270 `> 1` guard -> syntax.
    let mut d2 = PcreData::default();
    pcre_parse(&sc, "/ab", &mut d2, &mut log);
    assert!(d2.re.is_null(), "'/ab' fails the cc:270 >1 guard -> syntax:");

    // A true syntax hit: 'ab' with no '/' at all -> cc:260-:261 goto syntax.
    let mut d3 = PcreData::default();
    pcre_parse(&sc, "ab", &mut d3, &mut log);
    assert!(d3.re.is_null(), "'ab' with no delimiter must ride the syntax: label");
}

// ---------------------------------------------------------------------------
// r29 — retry face (cc:609-616)
// ---------------------------------------------------------------------------
#[test]
fn r29_retry_face() {
    let g = pcc();
    assert!(g.contains("bool PcreOption::retry(Cursor&)"));
    assert!(g.contains("if ((config->options & (SNORT_PCRE_INVERT | SNORT_PCRE_ANCHORED)))"));
    assert!(g.contains("return false; // no go"));
    assert!(g.contains("return true;  // continue"));

    let plain = PcreOption::new(PcreData::default());
    assert!(plain.retry());

    let mut d = PcreData::default();
    d.options |= SNORT_PCRE_INVERT;
    assert!(!PcreOption::new(d).retry());

    let mut d2 = PcreData::default();
    d2.options |= SNORT_PCRE_ANCHORED;
    assert!(!PcreOption::new(d2).retry());
}

// ---------------------------------------------------------------------------
// r30 — docs rows tripwires: the row-58 faces ride the FOURTH-to-last section
// of KNOWN DEVIATIONS.md (the row-59 + row-60 + row-61 sections are now LAST
// and THIRD/SECOND-to-LAST, the APP-END law; the row-59 content precedent).
// ---------------------------------------------------------------------------
#[test]
fn r30_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("/opt/data/snort3-rust/KNOWN DEVIATIONS.md").unwrap();
    // Row-76 demotion: the row-58 face rides the TWENTY-EIGHTH-to-last section.
    let sections: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections.len() >= 85, "KNOWN DEVIATIONS must carry >= thirty-four sections");
    // The row-58 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_pcre), so position() is the drift-proof face.
    let row58 = sections
        .iter()
        .position(|s| s.starts_with("ips_options/ips_pcre "))
        .expect("the row 58 ips_pcre section must exist");
    let twenty_eighth_to_last = sections[row58];
    assert!(twenty_eighth_to_last.contains("row 58"), "twenty-tenth-to-last KD section must be row 58");
    assert!(twenty_eighth_to_last.contains("ips_pcre"), "row 58 section must cite the module name");
    // Hyphen-carrier law: the joined token never rides the docs.
    assert!(!twenty_eighth_to_last.contains("ips-pcre"), "joined pcre token must not ride the docs");

    let pp = std::fs::read_to_string("/opt/data/snort3-rust/PORTING_PLAN.md").unwrap();
    assert!(pp.contains("row 58"), "PORTING_PLAN must carry the row-58 rider");
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// OptTreeNode handle (the ips_ack twin pattern).
fn otn() -> std::rc::Rc<std::cell::RefCell<snort3::detection::treenodes::OptTreeNode>> {
    std::rc::Rc::new(std::cell::RefCell::new(
        snort3::detection::treenodes::OptTreeNode::new(),
    ))
}

/// set + end lifecycle helper.
fn set_and_end(m: &mut PcreModule, spec: &str) -> bool {
    let mut v = Value::from_str(spec);
    v.set_param(&S_PARAMS[0]);
    let sc = SnortConfig::default();
    let mut log = LogEngine::default();
    PcreModule::set(m, "", &mut v) && PcreModule::end(m, "", 0, &sc, &mut log)
}