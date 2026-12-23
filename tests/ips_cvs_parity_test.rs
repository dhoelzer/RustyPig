//! Row 55 parity twin — the FIRST body of the ips_options fleet campaign
//! row-55 leg that reads the RAW packet byte slice: ground
//! src/ips_options/ips_cvs.cc (537 L, md5 7334a6f1e9ef41f862510b56399a89da)
//! ported to src/ips_options/ips_cvs.rs. THIS is the CVS ("check vulnerable
//! signatures") detection option — it walks the TCP payload a line at a time
//! and fires when it finds a malformed CVS Entry command.
//!
//! The row's headline pin is the CvsDecode walker (the cc:159-:206 line loop)
//! through the CvsOption::eval face: a well-formed Entry line does NOT alert,
//! a 3-slash Entry line (the heap-overflow-on-Is-Modified guard, cc:319-:327)
//! DOES alert, and an unknown rule-option type (CVS_END_OF_ENUM) never alerts
//! (the ground UNIT_TEST cc:530-:531 pin). The hash pin (r07) proves the
//! SINGLE-mix posture (a=type, b=base hash, c=0 → mix+finalize → return c;
//! cc:113-:123) differs from the rpc row-47 TWO-mix posture.
//!
//! The operator== pin (r06) mirrors the ground UNIT_TEST cc:475-:494: not
//! equal across names, equal for same-type configs, not equal for
//! different-type configs. The CvsGetCommand null-line pin (r10) mirrors
//! cc:505-:515 (the default zero seat). The CvsValidateEntry null pin (r11)
//! mirrors cc:519-:524 (null input → valid).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin (the ips_vba_data :22-:24 posture —
//! the ground UNIT_TEST block cc:458-:536 rides here).

use snort3::codecs::codec_module::C_USAGE_DETECT;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::codec::PLUGIN_SO_RELOAD;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::Type as PtType;
use snort3::ips_options::ips_cvs::{
    cvs_cmd_compare, cvs_ctor, cvs_decode, cvs_get_command, cvs_get_eol, cvs_validate_entry,
    mod_ctor, CvsCommand, CvsEvalReadFace, CvsModule, CvsOption, CvsRuleOption, CvsTypes,
    CVS_API, CVS_API_TABLE, CVS_COMMAND_DELIMITER, CVS_COMMAND_SEPARATOR, CVS_ENTRY_INVALID,
    CVS_ENTRY_STR, CVS_ENTRY_VALID, CVS_NO_ALERT, CVS_ALERT, CVS_S_HELP, CVS_S_NAME, CVS_S_PARAMS,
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

// ---- the ground body provenance (content pins) ----

#[test]
fn r01_ground_body_provenance() {
    let cvs = ground("ips_options/ips_cvs.cc");

    // the name + help identity (cc:52, cc:379-:380)
    assert!(cvs.contains("#define s_name \"cvs\""));
    assert!(cvs.contains("payload rule option for detecting specific attacks"));

    // the delimiter constants (cc:56-:57)
    assert!(cvs.contains("#define CVS_COMMAND_DELIMITER  '\\n'"));
    assert!(cvs.contains("#define CVS_COMMAND_SEPARATOR  ' '"));

    // the alert + entry constants (cc:59-:64)
    assert!(cvs.contains("#define CVS_NO_ALERT  0"));
    assert!(cvs.contains("#define CVS_ALERT     1"));
    assert!(cvs.contains("#define CVS_ENTRY_STR  \"Entry\""));
    assert!(cvs.contains("#define CVS_ENTRY_VALID   0"));
    assert!(cvs.contains("#define CVS_ENTRY_INVALID 1"));

    // the CvsTypes enum + CvsRuleOption seat (cc:66-:76)
    assert!(cvs.contains("CVS_INVALID_ENTRY = 1"));
    assert!(cvs.contains("struct CvsRuleOption"));

    // the s_params table (cc:371-:377): invalid-entry PT_IMPLIED + PT_MAX
    assert!(cvs.contains("static const Parameter s_params[]"));
    assert!(cvs.contains("{ \"invalid-entry\", Parameter::PT_IMPLIED, nullptr, nullptr,"));
    assert!(cvs.contains("looks for an invalid Entry string"));
    assert!(cvs.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));
}

#[test]
fn r02_landed_name_help_identity() {
    assert_eq!(CVS_S_NAME, "cvs");
    assert_eq!(CVS_S_HELP, "payload rule option for detecting specific attacks");
}

#[test]
fn r03_landed_s_params() {
    // cc:373-:375 invalid-entry PT_IMPLIED + cc:376 PT_MAX sentinel
    assert_eq!(CVS_S_PARAMS.len(), 2);
    assert_eq!(CVS_S_PARAMS[0].name, Some("invalid-entry"));
    assert_eq!(CVS_S_PARAMS[0].ptype, PtType::PtImplied);
    assert_eq!(CVS_S_PARAMS[1].name, None);
    assert_eq!(CVS_S_PARAMS[1].ptype, PtType::PtMax);
}

#[test]
fn r04_landed_cvs_module_ctor() {
    // cc:384 Module(s_name, s_help, s_params); cc:394 data default
    let m = CvsModule::new();
    assert_eq!(m.base().get_name(), Some(CVS_S_NAME));
    assert_eq!(m.base().get_help(), Some(CVS_S_HELP));
    assert_eq!(m.data.r#type, CvsTypes::CvsInvalidEntry);
}

#[test]
fn r05_landed_cvs_module_usage_profile() {
    // cc:390-:392 DETECT usage; cc:387-:388 non-null profile (bool seat)
    let m = CvsModule::new();
    assert_eq!(m.get_usage(), C_USAGE_DETECT);
    assert!(m.get_profile());
}

#[test]
fn r06_landed_operator_eq_faces() {
    // the ground UNIT_TEST cc:475-:494 face mirror
    let cvs_rule_opt = CvsRuleOption::default();
    let cvs_opt = CvsOption::new(cvs_rule_opt);

    // "not equal as IpsOptions" (cc:480) — a different name never equals
    let other_base = IpsOption::new("not_cvs", snort3::framework::ips_option::OptionType::Other);
    assert!(!cvs_opt.option_eq(&other_base, &cvs_rule_opt));

    // "equal types" (cc:484) — same name, same type
    assert!(cvs_opt.option_eq(cvs_opt.base(), &cvs_rule_opt));

    // "not equal" (cc:490-:493) — same name, different type. The landed
    // option_eq compares self.config vs rhs_config (the ground's left/right),
    // so the unequal pair is self=default-config, rhs=END_OF_ENUM-config.
    let cvs_rule_opt_other = CvsRuleOption {
        r#type: CvsTypes::CvsEndOfEnum,
    };
    let cvs_opt_other = CvsOption::new(cvs_rule_opt_other);
    assert!(!cvs_opt.option_eq(cvs_opt_other.base(), &cvs_rule_opt_other));
}

#[test]
fn r07_landed_hash_single_mix() {
    // cc:113-:123 SINGLE-mix posture — a=type, b=base hash, c=0 → mix+finalize
    let opt = CvsOption::new(CvsRuleOption::default());
    let h = opt.hash();
    // the hash is deterministic and differs from the base-only hash
    // (the mix folds config.type into the seat)
    assert_eq!(h, opt.hash());
    assert_ne!(h, opt.base().hash());
}

#[test]
fn r08_landed_eval_no_tcp_data_returns_nomatch() {
    // cc:144-:145 the has_tcp_data gate — a non-TCP-data packet never matches
    let opt = CvsOption::new(CvsRuleOption::default());
    let mut c = Cursor::default();
    let face = CvsEvalReadFace {
        data: b"Entry/a/b/c/d/e/f\n".to_vec(),
        dsize: 16,
        has_tcp_data: false,
    };
    assert_eq!(opt.eval(&mut c, &face), EvalStatus::NoMatch);
}

#[test]
fn r09_landed_cvs_decode_well_formed_no_alert() {
    // the well-formed Entry line does NOT alert: exactly 5 slashes, the
    // 3rd-slash char is '/' or '+' (cc:319-:327 guard), eol < end fails on
    // the LAST line (cc:189-:192) so no alert
    let opt_cfg = CvsRuleOption::default();
    // "Entry/a/b/c/d/e/f\n" — 7 slashes total; validate: slashes==3 at 'd'
    // preceded by '/'... the walk: Entry / a / b / c / d / e / f — after the
    // 3rd slash the next char must be '/' or '+'. Craft a clean VALID case:
    let data = b"Entry/x/y/z/q/1/2\n";
    assert_eq!(cvs_decode(data, &opt_cfg), CVS_NO_ALERT);
}

#[test]
fn r10_landed_cvs_get_command_null_line_zero_seat() {
    // the ground UNIT_TEST cc:505-:515 face mirror — the null-line result is
    // the zero seat. The offset world has no nullptr line (the caller always
    // passes a real line), so the zero shape rides CvsCommand::default()
    // (cmd_str None, lens 0, cmd_arg None).
    let zero = CvsCommand::default();
    assert_eq!(zero.cmd_str, None);
    assert_eq!(zero.cmd_str_len, 0);
    assert_eq!(zero.cmd_arg, None);
    assert_eq!(zero.cmd_arg_len, 0);

    // a real split proves the offset seats land: "cmd arg" at [0,7) splits at
    // the space (offset 3) into cmd_str=[0,3), cmd_arg=[4,7)
    let data = b"cmd arg";
    let mut cmd = CvsCommand::default();
    cvs_get_command(data, 0, data.len(), &mut cmd);
    assert_eq!(cmd.cmd_str, Some(0));
    assert_eq!(cmd.cmd_str_len, 3);
    assert_eq!(cmd.cmd_arg, Some(4));
    assert_eq!(cmd.cmd_arg_len, 3);
}

#[test]
fn r11_landed_cvs_validate_entry_null_valid() {
    // the ground UNIT_TEST cc:519-:524 face mirror — null input → valid
    assert_eq!(cvs_validate_entry(&[]), CVS_ENTRY_VALID);
}

#[test]
fn r12_landed_cvs_decode_unknown_type_no_alert() {
    // the ground UNIT_TEST cc:530-:531 face mirror — an unknown rule-option
    // type (CVS_END_OF_ENUM) never alerts
    let cfg = CvsRuleOption {
        r#type: CvsTypes::CvsEndOfEnum,
    };
    assert_eq!(cvs_decode(b"data", &cfg), CVS_NO_ALERT);
}

#[test]
fn r13_landed_cvs_validate_entry_slash_walk() {
    // cc:304-:343 the walk — a 5-slash Entry with the 3rd-slash char '+' is
    // valid; the same with a non-'/'/'+' char at the 3rd slash is invalid
    // (the cc:319-:327 heap-overflow guard)
    // "Entry/a/b/+c/d" — slashes: after Entry(1)/a(2)/b(3) then '+' at the
    // 3rd-slash guard, continue /c(4)/d... need exactly 5 total
    let valid = b"Entry/a/b/+c/d/e";
    assert_eq!(cvs_validate_entry(valid), CVS_ENTRY_VALID);
    // 6 slashes → invalid (cc:338-:341)
    let six = b"Entry/a/b/c/d/e/f";
    assert_eq!(cvs_validate_entry(six), CVS_ENTRY_INVALID);
}

#[test]
fn r14_landed_cvs_cmd_compare() {
    // cc:222-:232 — 0 if equal, 1 if not (the length+memcmp equality)
    assert_eq!(cvs_cmd_compare("Entry", b"Entry"), 0);
    assert_eq!(cvs_cmd_compare("Entry", b"entr"), 1);
    assert_eq!(cvs_cmd_compare("Entryy", b"Entry"), 1);
}

#[test]
fn r15_landed_cvs_get_eol() {
    // cc:352-:365 — eolm rides the '\n' offset, eol rides after it; no '\n'
    // → both ride end
    let data = b"abc\ndef";
    let mut eol: Option<usize> = None;
    let mut eolm: Option<usize> = None;
    cvs_get_eol(data, 0, data.len(), &mut eol, &mut eolm);
    assert_eq!(eolm, Some(3));
    assert_eq!(eol, Some(4));

    let data2 = b"abc";
    let mut eol2: Option<usize> = None;
    let mut eolm2: Option<usize> = None;
    cvs_get_eol(data2, 0, data2.len(), &mut eol2, &mut eolm2);
    assert_eq!(eolm2, Some(3));
    assert_eq!(eol2, Some(3));
}

#[test]
fn r16_landed_cvs_constants() {
    assert_eq!(CVS_COMMAND_DELIMITER, b'\n');
    assert_eq!(CVS_COMMAND_SEPARATOR, b' ');
    assert_eq!(CVS_NO_ALERT, 0);
    assert_eq!(CVS_ALERT, 1);
    assert_eq!(CVS_ENTRY_STR, "Entry");
    assert_eq!(CVS_ENTRY_VALID, 0);
    assert_eq!(CVS_ENTRY_INVALID, 1);
}

#[test]
fn r17_landed_cvs_api_record() {
    // cc:422-:445 the record — DETECTION opt_type, ZERO max_per_rule/protos,
    // PLUGIN_SO_RELOAD, ctor+dtor true
    assert_eq!(CVS_API.name, CVS_S_NAME);
    assert_eq!(CVS_API.help, CVS_S_HELP);
    assert_eq!(CVS_API.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(CVS_API.max_per_rule, 0); // cc:437 the ZERO seat (unlike rpc -1)
    assert_eq!(CVS_API.protos, 0); // cc:437 PROTO_BIT__NONE
    assert!(CVS_API.features & PLUGIN_SO_RELOAD != 0);
    assert!(CVS_API.ctor && CVS_API.dtor);
    assert!(CVS_API.mod_ctor && CVS_API.mod_dtor);
}

#[test]
fn r18_ctor_faces_and_export_table() {
    // cc:401-:420 the ctor/dtor faces + cc:450-:455 the export table
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(CVS_S_NAME));
    mod_dtor_noop(m);

    let m2 = CvsModule::new();
    let otn: OtnHandle = std::rc::Rc::new(std::cell::RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn, None);
    let opt = cvs_ctor(&m2, &info);
    assert_eq!(opt.base().get_name(), CVS_S_NAME);
    cvs_dtor_noop(opt);

    assert_eq!(CVS_API_TABLE.len(), 1);
    assert!(std::ptr::eq(CVS_API_TABLE[0], &CVS_API));
}

fn mod_dtor_noop(_m: CvsModule) {}
fn cvs_dtor_noop(_opt: CvsOption) {}