//! snort — the real CLI entry point.
//!
//! Ground face: `main.cc:1295` `int main(int argc, char* argv[])` (ground
//! `src/main.cc` 1315 L / md5 `48b9e248938bb9ab9510c05a57d5464a`,
//! READ-ONLY). The ground `main()` is a thin orchestrator:
//!
//! ```cpp
//! int main(int argc, char* argv[]) {
//!     set_mem_constraint_handler_s(log_safec_error);   // NOT landed
//!     set_str_constraint_handler_s(log_safec_error);   // NOT landed
//!     const char* s = getenv("SNORT_PROMPT"); if (s) prompt = s;
//!     set_thread_type(STHREAD_TYPE_MAIN);              // NOT landed
//!     Snort::setup(argc, argv);                        // LANDED (snort_.rs)
//!     if ( set_mode() ) snort_main();                  // set_mode face + spine legs
//!     Snort::cleanup();                                // LANDED (snort_.rs)
//!     return main_exit_code;
//! }
//! ```
//!
//! This binary lands the ONE leg that has a landed Rust face today: the
//! command-line driver `parse_cmd_line` (row 21, `src/parser/cmd_line.rs`,
//! ground `parser/cmd_line.cc` 174 L / md5
//! `921c7804db05a4f14cbae2cce5a4a11c`). It parses argv exactly as the ground
//! driver does (two-pass ArgList walk, `MEDq` special gate, `set_arg` type
//! switch, `check_flags`, terminal `FatalError` leg) over the landed
//! `SnortModule::set` ladder, then reports the parsed config record and exits
//! with the ground's exit discipline:
//!
//!   * 0 — argv parsed clean (the ground would proceed to `Snort::setup`).
//!   * 1 — the terminal `FatalError` leg fired (parse errors present; the
//!     ground `FatalError` exits the process — `cmd_line.cc:169-171`).
//!
//! WALLED legs (declared, NOT fabricated — each is a structural stub that
//! reports honestly instead of pretending to run the IDS):
//!
//!   * `Snort::setup` / `snort_main` / `Snort::cleanup` — the packet-processing
//!     orchestration (the `main.cc.rs` structural port). The DAQ / analyzer /
//!     swapper pipeline is the layer-14+ item (plan row 20 / `packet_io`), so
//!     this binary does NOT spin up a capture loop. It stops after the CLI leg
//!     and says so.
//!   * `set_mem_constraint_handler_s` / `set_str_constraint_handler_s` — C
//!     SafeC constraint handlers, no Rust face.
//!   * `set_thread_type(STHREAD_TYPE_MAIN)` — requires the ProcessState wiring.
//!   * `VERSION` / `BUILD` — ground substitutes these from `config.cmake.h.in`
//!     at build time; no version string is landed in the crate, so `-V` reports
//!     the honest "VERSION not landed" face rather than inventing a number.
//!
//! A parity twin lives at `tests/snort_bin_parity_test.rs` (ground `main.cc`
//! identity + the binary's exit-code discipline over the landed driver).

use std::process::ExitCode;

use snort3::main::snort_module::{NullWorld, RUN_FLAG__PAUSE, RUN_FLAG__READ};
use snort3::main::snort_::Snort;
use snort3::main::spine_world::SpineWorld;
use snort3::parser::cmd_line::parse_cmd_line;

/// The ground `SNORT_PROMPT` env face (`main.cc:1300` / `snort.cc:131`).
/// The ground default prompt is `o")~ ` (the Snort++ prompt). We mirror the
/// env override; the default literal is a cite, not a re-fork.
fn prompt() -> String {
    std::env::var("SNORT_PROMPT").unwrap_or_else(|_| "o\")~ ".to_string())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    // argv[0] is the program name; the ground ArgList walks the FULL argv
    // (including argv[0]), and `parse_cmd_line` expects the same shape.
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();

    let mut world = NullWorld::default();
    let result = parse_cmd_line(&argv_refs, &mut world);

    match result {
        Some(mut r) => {
            let _ = prompt(); // the SNORT_PROMPT face is carried, not re-printed

            // ---- Option A: drive the real Snort::setup / Snort::cleanup ----
            // The CLI gate above is the ground's parse leg (main.cc :1301
            // Snort::setup -> snort.cc :124 parse_cmd_line). Only a CLEAN
            // parse proceeds (the None arm above is the ground FatalError
            // exit). The spine world is the crate's first concrete SnortWorld;
            // its legs ride the landed faces (PacketManager/SFDaq/Trough/
            // LogEngine) or sit as honest seats (DEV-019), so the ladders run
            // without fabricating capture work. The packet LOOP itself is the
            // never-landed DAQ body (row 30) — this runs the setup/teardown
            // spine over the landed faces, not a live capture.
            let mut spine = SpineWorld::default();
            // Tier 1 item 1: the CLI parse leg stamped RUN_FLAG__READ on the
            // PARSE BAG's config (snort_module.rs :1291/:1577/:1581), but the
            // spine world carries its OWN default SnortConfigp.  The DAQ
            // init leg (spine_world.rs daq_bus_init) reads read_mode() off the
            // world's config, so stamp the flag here — before Snort::setup —
            // so the "pcap DAQ configured to read-file." line (sfdaq.rs :621)
            // fires on the read leg.  (cc snort.cc :124 parse_cmd_line writes
            // the process-global snort_config; the Rust world owns its copy.)
            if (r.mirror.run_flags & RUN_FLAG__READ) != 0 {
                if let Some(sc) = spine.sc.as_ref() {
                    sc.borrow_mut().run_flags |= RUN_FLAG__READ;
                }
            }
            // DEV-033 layer 5: replay the output_flags the CLI parse stored on
            // the mirror (-d => OUTPUT_FLAG__APP_DATA, -X => VERBOSE_DUMP,
            // -C => CHAR_DATA) onto the spine's real SnortConfig, so the
            // dispatch_main_hook LogNetData arm can read conf.output_app_data()
            // (snort_configp.rs :2844). The mirror's -d/-X/-C arms
            // (snort_module.rs :1216/:1332) can only touch the mirror because
            // the parse leg runs against NullWorld; here we copy the bits over.
            if let Some(sc) = spine.sc.as_ref() {
                sc.borrow_mut().output_flags = r.mirror.output_flags;
            }
            // Copy the CLI-parsed daq_config (with -i interfaces) to the spine
            // so the live-mode leg can access the interface list.
            if let Some(ref cli_daq) = r.mirror.daq_config {
                spine.daq_config.inputs = cli_daq.inputs.clone();
            }
            // Phase 2 unit 4: replay the `-R` aux-rules string the CLI parse
            // filled on the mirror (SnortConfigMirror.rules, snort_module.rs
            // :731; the -R leg at :1307 calls parser_append_rules into it) onto
            // the spine's rules seat, so the SnortConfigWorld::parse_rules seam
            // leg can drive the real parse_rules_driver over it. Only the aux
            // string carries CLI state (policies/counts are seeded by the
            // driver + PolicyMap ctor invariant); RuleCoreState is not Clone,
            // so the String field rides by value. Ground: the rule state lives
            // on SnortConfig and ParseRules (parser.cc :443) reads it.
            spine.rules.s_aux_rules = std::mem::take(&mut r.mirror.rules.s_aux_rules);
            // cc snort_config.cc :483 stdin_rules = cmd_line_conf->stdin_rules
            // (the --stdin-rules flag, snort_module.cc :1225-:1226). Replay the
            // mirror flag onto the spine rules seat so the parse_rules_driver
            // stdin leg (parse_rule.rs, cc parser.cc :494-501) fires.
            spine.rules.stdin_rules = r.mirror.stdin_rules;
            // The `-c` config path replay (same precedent as the -R rules
            // replay above): the CLI `-c` leg stored the value on the mirror
            // (SnortConfigMirror.conf_files, snort_module.rs :729; the -c arm
            // at snort_module.rs :1221 rides ConfFiles::config_conf — the
            // ground's config_conf, config_file.cc :167-:170; the -c option
            // face itself: snort_module.cc :249). Copy it onto the world's
            // conf_files seat so SpineWorld::get_snort_conf hands the path to
            // parse_snort_conf (snort_.rs :407-:408), making the landed
            // snort.lua eval leg (managers::lua_config::eval_lua_config, the
            // sh-ell.cc :620+ Shell::configure essence) reachable from the
            // real `-c` flow. Only lua_conf carries the CLI state here
            // (snort_conf_dir is not replayed — no consumer on this unit's
            // path needs it; keep the unit minimal).
            spine.conf_files.lua_conf = std::mem::take(&mut r.mirror.conf_files.lua_conf);
            // DEV-033 layer 5: replay the -L value onto the spine's real
            // SnortConfig (SnortConfig::set_log_mode, snort_configp.rs :2340).
            // The parse leg stored the raw string on the mirror (the mirror
            // cannot call set_log_mode because that needs SnortConfigWorld);
            // here, with the spine world in hand, we set sc.output and the
            // SnortLog main hook so the read/live loops emit packet dumps.
            if !r.mirror.log_mode.is_empty() {
                let mode = r.mirror.log_mode.clone();
                // Take the config out so `sc` and `spine` don't alias
                // (set_log_mode needs &mut SnortConfig AND &mut SpineWorld).
                if let Some(sc_rc) = spine.sc.take() {
                    sc_rc.borrow_mut().set_log_mode(&mode, &mut spine);
                    spine.sc = Some(sc_rc);
                }
            }
            // Phase 2 unit 3: replay the -A value onto the spine's real
            // SnortConfig (SnortConfig::set_alert_mode, snort_configp.rs
            // :2317) — sets sc.output, OUTPUT_FLAG__ALERTS and the
            // DetectionEngineInspect main hook (cc snort_config.cc :962-:963),
            // dispatched by the spine_world dispatch_main_hook arm. The -L
            // replay above and this leg are mutually exclusive faces (ground:
            // -L log mode vs -A alert mode); when both are present the -L
            // replay wins, matching the -L dump parity baseline.
            if r.mirror.log_mode.is_empty() && !r.mirror.alert_mode.is_empty() {
                let mode = r.mirror.alert_mode.clone();
                if let Some(sc_rc) = spine.sc.take() {
                    sc_rc.borrow_mut().set_alert_mode(&mode, &mut spine);
                    spine.sc = Some(sc_rc);
                }
            }
            // Replay -l log_dir from mirror to spine (the CLI parse stores it
            // on the mirror because the parse leg runs against NullWorld).
            if let Some(sc) = spine.sc.as_ref() {
                if !r.mirror.log_dir.is_empty() {
                    sc.borrow_mut().set_log_dir(Some(&r.mirror.log_dir));
                }
            }
            // Logger pipeline startup (ground snort.cc:173 + analyzer.cc:686):
            // load logger APIs → instantiate the configured output → open it
            // (creates the alert_fast.txt file in log_dir for -A fast -l <dir>).
            {
                snort3::loggers::loggers::load_loggers();
                let (out_name, out_flags, log_dir) = spine.sc.as_ref()
                    .map(|sc| {
                        let b = sc.borrow();
                        (b.output.clone(), b.output_flags, b.log_dir.clone())
                    })
                    .unwrap_or_default();
                if !out_name.is_empty() {
                    snort3::managers::event_manager::EventManager::instantiate(&out_name, out_flags);
                }
                // open_outputs needs ThreadState + NamingConfig from the spine
                let ts = snort3::main::thread::ThreadState::default();
                let conf = snort3::main::thread::NamingConfig {
                    log_dir: log_dir.clone(),
                    ..Default::default()
                };
                snort3::managers::event_manager::EventManager::open_outputs(&ts, &conf);
                // Ground: a critical logger open failure is FatalError —
                // [[noreturn]] + _exit(EXIT_FAILURE) (messages.cc:294-304;
                // e.g. `-l <file>` resolves the log path to <file>/
                // alert_fast.txt, the open fails ENOTDIR, ground dies
                // loudly). The port's open_log_file records the pending
                // fatal (text_log.rs) because the logger's local LogEngine
                // (alert_fast.rs:198) is dropped unread — so print the
                // emitted FATAL bytes here (stderr, like FatalError) and
                // exit 1. `-l <dir>` success never sets the flag (exit 0).
                if snort3::managers::event_manager::EventManager::critical_log_open_fatal() {
                    use std::io::Write;
                    if let Some(text) = snort3::log::text_log::take_critical_log_open_fatal() {
                        let _ = std::io::stderr().write_all(text.as_bytes());
                        let _ = std::io::stderr().flush();
                    }
                    std::process::exit(1);
                }
            }
            // DEV-033 layer 8 + Phase 0 ordering fix: stream the envelope legs
            // (banner / DAQ-config / Retry queue / ++ [0] / -- [0]) STRAIGHT to
            // stdout so they interleave with the packet dumps in real time —
            // ground's LogMessage writes to stdout live (messages.cc). Without
            // this the buffered LogEngine.out face is drained only once at
            // end-of-run (transcript() below). Phase 0: the flag is armed
            // BEFORE Snort::setup — ground's Snort::init banner / "DAQ
            // configured to read-file." / Commencing legs (snort.cc :129-:135,
            // sfdaq.cc :302, main.cc :1058) emit live, so the Rust envelope
            // must stream from the same point or the banner lands in the tail
            // buffer (the observed mis-order vs ground2_L_dump.txt).
            spine.stream_stdout = true;
            // DEV-033 Phase 0: arm the LogEngine-level stream flag TOO — the
            // direct `log_message_stdout` callers (sfdaq.rs :637 "DAQ
            // configured to read-file.", stats_dump.rs the statistics
            // sections) bypass SpineWorld::log_message's branch, so without
            // this they buffered into LogEngine.out and the tail transcript()
            // drain replayed them AFTER cleanup's "Snort exiting" (the
            // observed mis-order vs ground2_L_dump.txt). With the flag set,
            // LogEngine::emit writes Stdout-phase events straight to stdout
            // in emission order; the transcript() drain below stays as the
            // residual face (stderr/syslog legs + any pre-arm buffer).
            spine.log.stream_stdout = true;
            Snort::setup(&mut spine, argv_refs.len() as i32, &argv_refs);

            // ---- DEV-033 Phase 0: the set_mode seat (ground main.cc :1310
            // `if ( set_mode() ) snort_main();`). The Commencing/Paused line
            // is emitted ONCE per process here (main.cc :1055/:1051) — before
            // the read/live legs, after Snort::setup's banner legs.
            let paused = spine
                .sc
                .as_ref()
                .map(|sc| (sc.borrow().run_flags & RUN_FLAG__PAUSE) != 0)
                .unwrap_or(false);
            if snort3::main::main_cc::set_mode(&mut spine, paused) {
                // snort_main() -> main_loop(): the read/live legs below ride
                // the landed spine faces (the packet loop itself is row 30).
            }

            // ---- Phase 2: read-mode pcap leg ----
            // If -r was passed, read the pcap files and count packets.
            // This is the minimal read-mode path: no decode/flow/inspector
            // dispatch yet, just "read file, alloc packets, count them".
            let read_mode = (r.mirror.run_flags & RUN_FLAG__READ) != 0;

            // (DEV-033 layer 8: stream_stdout is now armed BEFORE Snort::setup
            // above — Phase 0 ordering fix, ground snort.cc :129-:135.)

            // ---- Phase 3: live-mode interface leg ----
            // If -i was passed (and -r was NOT), capture from the interface.
            let live_mode = !read_mode;
            if live_mode {
                // Clone the inputs to avoid borrowing spine while calling capture_live.
                let devices = spine.daq_config.inputs.clone();
                if !devices.is_empty() {
                    for device in devices {
                        match spine.capture_live(&device, -1, 1000) {
                            Ok(_count) => {}
                            Err(e) => eprintln!("  -> error: {e}"),
                        }
                    }
                } else {
                    println!("Live mode requested but no interfaces specified (-i <iface>)");
                }
            }
            if read_mode {
                let mut total_packets = 0;
                let mut files_read = 0;

                // Iterate the trough queue and read each pcap.
                // The trough owns the file list; we borrow it immutably
                // to get paths, then read through the spine.
                let trough = &r.mirror.trough;
                let n_sources = trough.object_list_len();

                for i in 0..n_sources {
                    if let Some(pro) = trough.object_at(i) {
                        let _ = i;

                        // Use SpineWorld::read_pcap_file to read the pcap.
                        // The arg is either a file path or a directory path
                        // depending on SourceType.
                        let path = std::path::Path::new(&pro.arg);
                        if path.is_dir() {
                            // Directory: read all .pcap files in it.
                            match spine.read_pcap_dir(&pro.arg) {
                                Ok((_count, files)) => {
                                    files_read += files.len();
                                }
                                Err(e) => {
                                    eprintln!("  -> error: {}", e);
                                }
                            }
                        } else if path.is_file() {
                            // Single file: read it.
                            match spine.read_pcap_file(&pro.arg) {
                                Ok(count) => {
                                    total_packets += count;
                                    files_read += 1;
                                }
                                Err(e) => {
                                    eprintln!("  -> error: {}", e);
                                }
                            }
                        } else {
                            eprintln!("  -> path does not exist: {}", pro.arg);
                        }
                    }
                }

                // DEV-033 Phase 0: the "Read complete" / DAQ-stats / decode-stats
                // / codec-slot audit printlns were REMOVED — ground's read leg
                // (analyzer.cc main_read, main.cc :127) emits none of them; the
                // end-of-read accounting rides the landed statistics sections
                // (stats_dump.rs Packet/codec/Module/Summary) instead. The
                // counters below stay as the honest audit seat.
                let _ = (total_packets, files_read);
                let _ = snort3::protocols::packet_manager::daq_stats_get();
                let _ = snort3::protocols::packet_manager::decode_stats_get();
            }

            // set_mode() -> snort_main(): the packet loop is WALLED (row 30),
            // so the spine stops at setup and tears the world back down.
            Snort::cleanup(&mut spine);

            // ---- Tier 1 item 1: the LogEngine stdout drain ----
            // The ground writes the banner / DAQ-config / lifecycle / stats
            // legs straight to stdout (snort.cc :129-:135/:346, stats.cc
            // collect_stats_snapshot).  The Rust LogEngine buffers every leg
            // into LogEngine.out (messages.rs :149-:151); this drain is the
            // stdout face — the transcript() concatenation IS the ground's
            // stdout stream.  Phase 0: with stream_stdout armed before
            // Snort::setup the envelope legs now stream live and never enter
            // the buffer, so this drain is the residual-capture face only
            // (kept for any leg that rides the buffered path).  (The parity
            // test snort_bin_parity_test.rs pins only exit codes — no
            // output-content pins.)
            let transcript = spine.log.transcript();
            if !transcript.is_empty() {
                print!("{transcript}");
            }
            ExitCode::SUCCESS
        }
        None => {
            // The terminal FatalError leg fired inside parse_cmd_line (it has
            // already emitted "see prior %d errors" through the LogEngine).
            // The ground FatalError exits the process here.
            eprintln!("{}", prompt());
            eprintln!("Fatal: command-line parse failed — see prior errors.");
            ExitCode::FAILURE
        }
    }
}