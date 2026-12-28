//! Verbose-display parity twin — `-v` implies the `-L dump` packet display
//! when no explicit `-L` was given (the `-v -d -e` no-display fix).
//!
//! Ground basis (READ-ONLY /opt/data/snort3-src): `-v` is log verbosity only
//! (snort_module.cc :861-:862 `enable_log_verbose`), `-d`/`-e` only set
//! OUTPUT_FLAG__APP_DATA / OUTPUT_FLAG__SHOW_DATA_LINK (snort_module.cc
//! :770-:774) — NONE of them ever install the packet-display main hook.
//! Ground packet display requires `set_log_mode` (snort_config.cc :970-:978,
//! the ONLY path to `Analyzer::set_main_hook(snort_log)`; analyzer.cc :220
//! dispatches the hook per packet, default `snort_ignore` = silence).
//! The port therefore stamps the mirror log_mode to LOG_DUMP in the
//! post-parse leg of `parse_cmd_line` (src/parser/cmd_line.rs) when VERBOSE
//! fired and no explicit -L/-A mode was given; the bin replay leg
//! (src/bin/snort.rs :138-:146) rides `SnortConfig::set_log_mode`
//! (snort_configp.rs :2344) which maps dump->codecs and installs
//! MainHook::SnortLog — the exact `-L dump` display path.

use snort3::main::snort_configp::{MainHook, SnortConfig, SnortConfigWorld};
use snort3::main::snort_module::{NullWorld, LOGGING_FLAG__VERBOSE};
use snort3::main::spine_world::SpineWorld;
use snort3::parser::cmd_line::parse_cmd_line;

#[allow(dead_code)] // ground referenced only in documentation, never in code
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
/// A minimal `SnortConfigWorld` recorder for the main-hook face.
struct Rec {
    hook: Option<MainHook>,
}
impl SnortConfigWorld for Rec {
    fn analyzer_set_main_hook(&mut self, h: MainHook) {
        self.hook = Some(h);
    }
}

/// (a) `-v` with `-d -e` and NO `-L`: the parse leg must stamp the mirror
/// log_mode to "dump" so the bin replay installs the SnortLog display hook.
#[test]
fn verbose_without_log_mode_implies_dump() {
    let argv = ["snort", "-i", "lo", "-v", "-d", "-e"];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-v -d -e must not be fatal");
    assert_ne!(
        r.mirror.log.logging_flags & LOGGING_FLAG__VERBOSE,
        0,
        "-v must set the VERBOSE logging flag"
    );
    assert_eq!(
        r.mirror.log_mode, "dump",
        "-v with no -L must auto-enable the dump log mode (the display fix)"
    );

    // Replay the stamped mode onto the spine exactly as src/bin/snort.rs
    // does, and assert the display hook lands.
    let mut spine = SpineWorld::default();
    if let Some(sc_rc) = spine.sc.take() {
        sc_rc.borrow_mut().set_log_mode(&r.mirror.log_mode, &mut spine);
        spine.sc = Some(sc_rc);
    }
    assert_eq!(
        spine.main_hook,
        Some(MainHook::SnortLog),
        "the auto-enabled mode must install the SnortLog main hook (display)"
    );
    let sc = spine.sc.as_ref().unwrap().borrow();
    assert_eq!(
        sc.output, "codecs",
        "dump must map to the codecs display output (snort_configp.rs :2344)"
    );
}

/// (b) An explicit `-L dump` alongside `-v` keeps the explicit value: the
/// auto-enable must not change it, and the hook is still SnortLog.
#[test]
fn explicit_log_mode_dump_with_verbose_still_snort_log() {
    let argv = ["snort", "-i", "lo", "-L", "dump", "-v"];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-L dump -v must not be fatal");
    assert_eq!(
        r.mirror.log_mode, "dump",
        "the explicit -L value must be preserved verbatim"
    );

    let mut spine = SpineWorld::default();
    if let Some(sc_rc) = spine.sc.take() {
        sc_rc.borrow_mut().set_log_mode(&r.mirror.log_mode, &mut spine);
        spine.sc = Some(sc_rc);
    }
    assert_eq!(
        spine.main_hook,
        Some(MainHook::SnortLog),
        "explicit -L dump must still install the SnortLog main hook"
    );

    // Order-independence: `-v` FIRST must not steal the -L either.
    let argv2 = ["snort", "-i", "lo", "-v", "-L", "codecs"];
    let mut w2 = NullWorld::default();
    let r2 = parse_cmd_line(&argv2, &mut w2).expect("-v -L codecs must not be fatal");
    assert_eq!(
        r2.mirror.log_mode, "codecs",
        "-L anywhere on the line must win over the -v auto-enable"
    );
    let mut sc = SnortConfig::default();
    let mut rec = Rec { hook: None };
    sc.set_log_mode(&r2.mirror.log_mode, &mut rec);
    assert_eq!(rec.hook, Some(MainHook::SnortLog));
}

/// (c) No `-v` at all: no auto-enable — log_mode stays empty (ground
/// posture: only -L installs the display hook).
#[test]
fn no_verbose_means_no_auto_log_mode() {
    let argv = ["snort", "-i", "lo", "-d", "-e"];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-d -e without -v must not be fatal");
    assert_eq!(
        r.mirror.log_mode, "",
        "without -v there must be NO auto-enabled log mode"
    );
    assert_eq!(r.mirror.log.logging_flags & LOGGING_FLAG__VERBOSE, 0);
}

/// (d) `-v` WITH `-A`: the alert-mode face owns the replay (the bin leg
/// snort.rs :155 gates alert replay on an empty log_mode); the auto-enable
/// must not steal it.
#[test]
fn verbose_with_alert_mode_keeps_alert_face() {
    let argv = ["snort", "-i", "lo", "-v", "-A", "fast"];
    let mut w = NullWorld::default();
    let r = parse_cmd_line(&argv, &mut w).expect("-v -A fast must not be fatal");
    assert_eq!(
        r.mirror.alert_mode, "fast",
        "the explicit -A value must be preserved"
    );
    assert_eq!(
        r.mirror.log_mode, "",
        "-v with -A must NOT stamp the log mode (the alert face wins)"
    );
}