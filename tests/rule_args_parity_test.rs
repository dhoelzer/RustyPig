// Parity twin for the CLI rule-argument faces (src/main/snort_module.rs):
// `-R` and `--rule` are DIFFERENT ground options and must NOT be conflated.
//
// GROUND SEMANTICS (verified against /opt/data/snort3-src):
//   - `-R`      (snort_module.cc:310-:311 help "<rules> include this rules
//               file in the default policy"; arm :831-:836) takes a rules
//               FILE PATH. The arm prepends the literal "include " so the
//               argument routes through the include-directive FSM leg
//               (parse_stream.rs state 0 -> 15 -> FSM_INC -> parse_include
//               -> get_config_file), which OPENS the named file and parses
//               its rules.
//   - `--rule`  (snort_module.cc:591-:592 help "<rules> to be added to
//               configuration; may be repeated"; arm :1193-:1194) takes an
//               INLINE rule string and passes it RAW to parser_append_rules
//               (no "include " prefix).
//
// This twin locks the correct faces:
//   (a) a LEGITIMATE `include <abs-path>` directive over a REAL rules file
//       loads that file's rule (rule_count == 1, OTN keyed, literal captured)
//       — the positive face of what `-R <file>` produces after the prefix.
//   (b) the CLI `-R` arm stores "include " + arg on the mirror (the ground
//       :831-:836 face), and the CLI `--rule` arm stores the arg RAW (the
//       ground :1193-:1194 face) — the two arms must NOT converge.
//   (c) regression lock: an include MISS still emits the can't-open
//       ParseError without aborting (rules_parity_test.rs S3 law).
//   (d) an "include "-prefixed INLINE rule (the invalid `-R <inline-rule>`
//       usage) is NOT counted as loaded — it fails with "can't open <action>",
//       matching what the ground would do with the same input.
//
// Harness pattern mirrored from tests/rules_parity_test.rs (Rep::new /
// stream_rules over the real parse_stream) and the parse_rule.rs
// parse_rules_driver_tests unit-4 template (action registration via
// get_interface, parse_rule_init, policy seeding).
#![allow(clippy::type_complexity, dead_code, unused_variables)]

use snort3::detection::parse_rule::{
    parse_rule_init, parse_rules_driver, parser_append_rules, RuleCoreState,
};
use snort3::detection::signature::otn_lookup;
use snort3::framework::ips_action::IpsActionPriority;
use snort3::log::messages::{Fatal, Phase};
use snort3::main::policy::IpsPolicy;
use snort3::parser::config_file::ConfFiles;
use snort3::parser::parse_conf::{ParseConf, SnortConfig};

// ----------------------------------------------------------------------
// Rep: the rules_parity_test.rs probe mirror (sc + pc + conf + conf_files +
// sctx), trimmed to what this twin needs.
// ----------------------------------------------------------------------
#[allow(dead_code)] // ground referenced only in documentation, never in code
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
struct Rep {
    sc: RuleCoreState,
    pc: ParseConf,
    conf: SnortConfig,
    conf_files: ConfFiles,
    sctx: snort3::parser::parse_stream::StreamCtx,
}

impl Rep {
    fn new() -> Rep {
        Rep {
            sc: RuleCoreState::new(),
            pc: ParseConf::new(),
            conf: SnortConfig::default(),
            conf_files: ConfFiles::default(),
            sctx: snort3::parser::parse_stream::StreamCtx::default(),
        }
    }

    /// The probe's real parse_rules_string over the REAL ported stream
    /// (rules_parity_test.rs :110-:125 REUSE). Fatal port aborts flow out
    /// as Err(Fatal) exactly where C's FatalError terminated the process.
    fn stream_rules(&mut self, s: &str) -> Result<(), Fatal> {
        self.pc.set_ips_policy(false);
        let r = snort3::parser::parse_stream::parse_stream(
            &mut self.sc,
            &mut self.pc,
            &self.conf,
            &self.conf_files,
            s.as_bytes(),
            &mut self.sctx,
        );
        self.pc.set_ips_policy(true);
        r
    }

    /// Drain the log transcript into a Vec<String> (the rules_parity_test
    /// Rep::drain pattern: split on newlines, pop ONE trailing empty piece —
    /// the terminator ParseError formats keep).
    fn drain_log(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        for ev in self.sc.log.out.drain(..) {
            let mut pieces: Vec<&str> = ev.text.split('\n').collect();
            if pieces.last().copied() == Some("") {
                pieces.pop();
            }
            for line in pieces {
                out.push(line.trim_end().to_string());
            }
        }
        out
    }

    /// Seed the action registry + one policy + parse_rule_init (the
    /// parse_rules_driver_tests unit-4 pattern).
    fn seed(&mut self) {
        self.sc
            .action_registry
            .get_interface("alert", IpsActionPriority::Alert);
        self.sc.action_registry.get_interface("log", IpsActionPriority::Log);
        parse_rule_init(&mut self.sc);
        let mut pol = IpsPolicy::new(0);
        pol.rules_shared = 0;
        self.sc.policies = vec![pol];
        self.sc.ips_policy_slot = 0;
    }
}

// ======================================================================
// (a) A LEGITIMATE `include <abs-path>` over a REAL rules file LOADS that
//     file's rule — the positive face of what `-R <file>` produces after
//     the ground's "include " prefix (snort_module.cc:833-:834).
// ======================================================================
#[test]
fn include_directive_over_real_file_loads_rule() {
    // Write a temporary rules file with one content-bearing rule. The
    // include directive below references it by ABSOLUTE path, which
    // get_config_file resolves via the absolute branch ("A") — no
    // include_path/conf_dir setup needed.
    let dir = std::env::temp_dir().join("rule_args_parity_include");
    std::fs::create_dir_all(&dir).expect("mktemp dir");
    let rules_path = dir.join("zz_include_rules.rules");
    let rule = "alert tcp any any -> any 80 (msg:\"FILE HIT\"; content:\"HELLO\"; sid:4000001; rev:1;)";
    std::fs::write(&rules_path, format!("{rule}\n")).expect("write rules file");

    let mut r = Rep::new();
    r.seed();

    // THE `-R <file>` FACE: the -R arm stores "include " + arg, and the
    // driver's aux leg runs it through the include-directive FSM, which
    // opens the named file and parses its rules.
    r.sc.s_aux_rules = format!("include {}\n", rules_path.display());

    parse_rules_driver(&mut r.sc, &r.conf, &r.conf_files)
        .expect("the include must not Fatal");

    assert_eq!(
        r.sc.counts.rule_count, 1,
        "the included file's rule must be LOADED (rule_count == 1)"
    );
    assert_eq!(r.sc.counts.skip_count, 0, "nothing may be skipped");

    // The rule is in the keyed table: otn_map under (gid=1 default,
    // sid=4000001) + the literal-content side table under the same key.
    let otn = otn_lookup(&r.sc.otn_map, 1, 4000001)
        .expect("OTN must be keyed at (gid 1, sid 4000001)");
    {
        let ob = otn.borrow();
        assert_eq!(ob.sigInfo.sid, 4000001, "sid must reach sigInfo");
        assert!(
            ob.sigInfo.message.contains("FILE HIT"),
            "msg payload must reach sigInfo, got {:?}",
            ob.sigInfo.message
        );
    }
    let lits = r
        .sc
        .literal_contents_by_rule
        .get(&(1, 4000001))
        .expect("literal_contents_by_rule must hold the rule's literals under (gid, sid)");
    assert!(!lits.is_empty(), "the content literal must be captured");
    assert!(
        lits.iter().all(|l| l.feasible),
        "a plain literal content must be feasible for the matcher"
    );

    let _ = std::fs::remove_file(&rules_path);
    let _ = std::fs::remove_dir(&dir);
}

// ======================================================================
// (b) CLI faces: `-R` stores "include " + arg (ground :831-:836); `--rule`
//     stores the arg RAW (ground :1193-:1194). The two arms must NOT
//     converge — they are different ground options.
// ======================================================================
#[test]
fn cli_R_prefixes_include_and_rule_passes_raw() {
    use snort3::main::snort_module::NullWorld;
    use snort3::parser::cmd_line::parse_cmd_line;

    let arg = "/etc/snort/rules/my.rules";

    // -R arm: "include " + arg (the ground file-include face).
    let argv = ["snort", "-R", arg];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-R must not be fatal");
    let aux = &r.mirror.rules.s_aux_rules;
    assert_eq!(
        aux,
        &format!("include {arg}\n"),
        "-R must store 'include ' + arg + newline (ground snort_module.cc:833-:834)"
    );

    // --rule arm: RAW arg, no prefix (the ground inline-rule face).
    let inline = "alert tcp any any -> any 80 (msg:\"CLI HIT\"; sid:4000002; rev:1;)";
    let argv2 = ["snort", "--rule", inline];
    let mut w2 = NullWorld::default();
    let r2 = parse_cmd_line(&argv2, &mut w2).expect("--rule must not be fatal");
    assert_eq!(
        r2.mirror.rules.s_aux_rules,
        format!("{inline}\n"),
        "--rule must store the RAW inline rule + newline (ground snort_module.cc:1193-:1194)"
    );
    assert!(
        !r2.mirror.rules.s_aux_rules.starts_with("include "),
        "--rule must NOT carry the 'include ' prefix"
    );

    // The two arms must NOT converge: -R's aux carries the prefix, --rule's
    // does not. (An earlier unit wrongly conflated them; this lock prevents
    // a repeat.)
    assert_ne!(
        r.mirror.rules.s_aux_rules, r2.mirror.rules.s_aux_rules,
        "-R and --rule are DIFFERENT ground faces and must not store the same aux string"
    );
}

// ======================================================================
// (c) Regression lock: an include MISS still routes through the include
//     FSM leg and emits the can't-open ParseError without aborting
//     (rules_parity_test.rs S3 law).
// ======================================================================
#[test]
fn legitimate_include_directive_still_emits_cant_open() {
    let mut r = Rep::new();
    r.seed();

    // "include some_file.rules\n" — a REAL include directive (state 0
    // latches 15 on the literal `include`, the next literal token triggers
    // FSM_INC -> parse_include -> get_config_file miss).
    let res = r.stream_rules("include some_file.rules\n");
    assert!(
        res.is_ok(),
        "the include miss is a ParseError, not a Fatal abort (S3 law)"
    );

    let pe = r.sc.log.get_parse_errors();
    assert!(pe >= 1, "the include miss must emit a ParseError (pe={pe})");
    let lines = r.drain_log();
    assert!(
        lines.iter().any(|l| l.contains("can't open some_file.rules")),
        "the error must name the missing file; got {lines:?}"
    );
    // Nothing was counted: no rule, no skip — the directive never became a
    // rule parse.
    assert_eq!(r.sc.counts.rule_count, 0);
    assert_eq!(r.sc.counts.skip_count, 0);
    let _ = Phase::Stdout; // (Phase face pinned by the import)
}

// ======================================================================
// (d) The INVALID `-R <inline-rule>` usage: an "include "-prefixed INLINE
//     rule is NOT counted as loaded — it fails with "can't open <action>",
//     exactly as the ground would fail on the same input. The inline form
//     is --rule, not -R.
// ======================================================================
#[test]
fn prefixed_include_inline_rule_is_not_loaded() {
    let mut r = Rep::new();
    r.seed();

    // What `-R '<inline rule>'` produces: "include " prepended to an inline
    // rule. The FSM sees `include`, latches 15, the next literal `alert`
    // triggers FSM_INC -> parse_include -> get_config_file miss -> "can't
    // open alert". This is INVALID usage (the ground fails identically).
    r.sc.s_aux_rules =
        "include alert tcp any any -> any 80 (msg:\"X\"; sid:4000003; rev:1;)\n".to_string();

    parse_rules_driver(&mut r.sc, &r.conf, &r.conf_files)
        .expect("the include miss is a ParseError, not a Fatal");

    assert_eq!(
        r.sc.counts.rule_count, 0,
        "the prefixed inline rule must NOT be counted as loaded"
    );
    let lines = r.drain_log();
    assert!(
        lines.iter().any(|l| l.contains("can't open alert")),
        "the invalid usage must surface 'can't open alert'; got {lines:?}"
    );
}