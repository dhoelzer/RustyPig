// Parity twin for the CLI `-R` rule-leg defect fix (src/main/snort_module.rs
// :1301 arm): `-R` carries an INLINE rule, not a file path, so the rule text
// must be appended RAW to s_aux_rules (the ground `--rule` arm face,
// snort_module.cc:1193-:1194). The old face prepended the literal "include "
// (mirroring ground cc :831-:836 verbatim), which mis-routed the rule through
// the include-directive FSM leg (parse_stream.rs state 0 -> 15 -> FSM_INC ->
// parse_include -> get_config_file "can't open <action>"), so the rule landed
// in skip_count instead of rule_count and `snort -R '<rule>'` never fired.
//
// This twin locks three faces:
//   (a) parser_append_rules RAW + parse_rules_driver over the aux leg ->
//       rule_count == 1, skip_count == 0, OTN in the keyed table (otn_map +
//       literal_contents_by_rule under (gid, sid)).
//   (b) the CLI -R path: parse_cmd_line over argv carrying -R + a rule string
//       -> mirror.rules.s_aux_rules must NOT start with "include " and must
//       equal the raw rule + "\n".
//   (c) regression lock: a string that LEGITIMATELY starts with the include
//       keyword still routes through the include-directive FSM leg and emits
//       the can't-open ParseError (the FSM leg itself is untouched; the twin
//       at tests/rules_parity_test.rs S3 pins the same face).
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
}

// ======================================================================
// (a) RAW aux string -> parse_rules_driver aux leg -> rule LOADED
// ======================================================================
// The fixed -R face appends the rule text RAW (parser_append_rules, no
// "include " prefix); driving parse_rules_driver over the aux leg must
// count the rule in rule_count (NOT skip_count), land an OTN in the keyed
// table, and capture the literal content under (gid, sid).
#[test]
fn aux_leg_raw_rule_counts_loaded_not_skipped() {
    let mut r = Rep::new();
    // Action registration via get_interface (the parity-test pattern,
    // rules_parity_test.rs :333-335).
    r.sc
        .action_registry
        .get_interface("alert", IpsActionPriority::Alert);
    r.sc.action_registry.get_interface("log", IpsActionPriority::Log);
    parse_rule_init(&mut r.sc); // reset counts (parse_rule.rs unit-4 mirror)
    let mut pol = IpsPolicy::new(0);
    pol.rules_shared = 0;
    r.sc.policies = vec![pol];
    r.sc.ips_policy_slot = 0;
    // The aux leg registers the sid/gid/msg meta keys for the duration of
    // the parse (parse_rule.rs :2732-:2735) so sigInfo.sid is applied; the
    // literal-content capture is NOT gated on registration (parse_rule.rs
    // :998-:1007), so `content` witnesses land without any seeding here.

    // THE FIXED FACE: RAW inline rule text, exactly what the -R arm now
    // stores (parser_append_rules appends s + "\n").
    let rule = "alert tcp any any -> any 80 (msg:\"CHAIN HIT\"; content:\"HELLO\"; sid:4000001; rev:1;)";
    parser_append_rules(&mut r.sc, rule);
    assert_eq!(
        r.sc.s_aux_rules,
        format!("{rule}\n"),
        "the -R arm must store the RAW rule + newline (no 'include ' prefix)"
    );
    assert!(
        !r.sc.s_aux_rules.starts_with("include "),
        "the aux string must NOT carry the 'include ' prefix (the defect)"
    );

    parse_rules_driver(&mut r.sc, &r.conf, &r.conf_files).expect("driver must not Fatal");

    // rule_count == 1, skip_count == 0: the rule is LOADED, not skipped.
    assert_eq!(
        r.sc.counts.rule_count, 1,
        "rule_count must be 1 after the RAW aux parse (was 0 under the 'include ' defect)"
    );
    assert_eq!(
        r.sc.counts.skip_count, 0,
        "skip_count must be 0 — the defect counted the rule here instead"
    );
    assert!(
        r.sc.s_aux_rules.is_empty(),
        "s_aux_rules must be cleared by the driver (cc :492)"
    );

    // The rule is in the keyed table: otn_map under (gid=1 default,
    // sid=4000001) + the literal-content side table under the same key.
    let otn = otn_lookup(&r.sc.otn_map, 1, 4000001)
        .expect("OTN must be keyed at (gid 1, sid 4000001)");
    {
        let ob = otn.borrow();
        assert_eq!(ob.sigInfo.sid, 4000001, "sid must reach sigInfo");
        // msg witness arrives in the two-token form with the quoted
        // TT_STRING in the opt slot (positional-swap twin, parse_rule.rs
        // :1176-:1181): the quotes ride verbatim — assert the payload.
        assert!(
            ob.sigInfo.message.contains("CHAIN HIT"),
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
}

// ======================================================================
// (b) CLI -R path: parse_cmd_line stores the rule RAW on the mirror
// ======================================================================
// The landed set-ladder (-R arm) must hand the raw rule text to
// parser_append_rules, so the mirror's rules.s_aux_rules is raw + "\n".
#[test]
fn cli_dash_R_stores_raw_rule_on_mirror() {
    use snort3::main::snort_module::NullWorld;
    use snort3::parser::cmd_line::parse_cmd_line;

    let rule = "alert tcp any any -> any 80 (msg:\"CLI HIT\"; content:\"HELLO\"; sid:4000002; rev:1;)";
    let argv = ["snort", "-R", rule];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-R must not be fatal");
    let aux = &r.mirror.rules.s_aux_rules;

    assert!(
        !aux.starts_with("include "),
        "-R must NOT prepend 'include ' (the defect): got {aux:?}"
    );
    assert_eq!(
        aux,
        &format!("{rule}\n"),
        "-R must store the raw rule text + newline on the mirror"
    );

    // The --rule arm (:1620, the already-correct ground cc :1194 face) must
    // land the IDENTICAL raw aux string — the two arms converge.
    let argv2 = ["snort", "--rule", rule];
    let mut w2 = NullWorld::default();
    let r2 = parse_cmd_line(&argv2, &mut w2).expect("--rule must not be fatal");
    assert_eq!(
        r2.mirror.rules.s_aux_rules, *aux,
        "-R and --rule must store the same raw aux string"
    );
}

// ======================================================================
// (c) Regression lock: a LEGITIMATE include directive still routes through
//     the include FSM leg (can't-open ParseError, no abort, no regression).
// ======================================================================
// The fix does NOT touch the include-directive FSM leg (parse_stream.rs
// state 0 -> 15 -> FSM_INC -> parse_include, locked by rules_parity S3).
// A string that legitimately starts with `include` must still emit the
// ParseError for the missing file — the defect fix must not regress that.
#[test]
fn legitimate_include_directive_still_emits_cant_open() {
    let mut r = Rep::new();
    r.sc
        .action_registry
        .get_interface("alert", IpsActionPriority::Alert);
    parse_rule_init(&mut r.sc);
    let mut pol = IpsPolicy::new(0);
    pol.rules_shared = 0;
    r.sc.policies = vec![pol];
    r.sc.ips_policy_slot = 0;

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
    // The error must have surfaced through the log transcript too (the
    // Phase face the drain reads), not only the counter.
    let _ = Phase::Stdout; // (Phase face pinned by the import)
}

// ======================================================================
// (d) The DEFECT face, proven wrong: an "include "-prefixed inline rule is
//     NOT counted as a loaded rule (guards the regression from the other
//     side: if someone re-adds the prefix, rule_count stays 0 and
//     skip_count catches it — the twin fails loudly).
// ======================================================================
#[test]
fn prefixed_include_rule_is_not_counted_as_loaded() {
    let mut r = Rep::new();
    r.sc
        .action_registry
        .get_interface("alert", IpsActionPriority::Alert);
    parse_rule_init(&mut r.sc);
    let mut pol = IpsPolicy::new(0);
    pol.rules_shared = 0;
    r.sc.policies = vec![pol];
    r.sc.ips_policy_slot = 0;

    // Simulate the OLD defective face: "include " prepended to an inline
    // rule. The FSM sees `include`, latches 15, the next literal `alert`
    // triggers FSM_INC -> can't open alert.
    r.sc.s_aux_rules =
        "include alert tcp any any -> any 80 (msg:\"X\"; sid:4000003; rev:1;)\n".to_string();

    parse_rules_driver(&mut r.sc, &r.conf, &r.conf_files)
        .expect("the include miss is a ParseError, not a Fatal");

    assert_eq!(
        r.sc.counts.rule_count, 0,
        "the prefixed rule must NOT be counted as loaded (the defect)"
    );
    let lines = r.drain_log();
    assert!(
        lines.iter().any(|l| l.contains("can't open alert")),
        "the defect face must surface 'can't open alert'; got {lines:?}"
    );
}