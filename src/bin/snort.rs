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
//!     Snort::setup(argc, argv);                        // WALLED (see below)
//!     if ( set_mode() ) snort_main();                  // WALLED (see below)
//!     Snort::cleanup();                                // NOT landed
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

use snort3::main::snort_module::{NullWorld, RUN_FLAG__READ};
use snort3::main::snort_::Snort;
use snort3::main::spine_world::SpineWorld;
use snort3::parser::cmd_line::parse_cmd_line;

/// The ground `SNORT_PROMPT` env face (`main.cc:1300` / `snort.cc:131`).
/// The ground default prompt is `o")~ ` (the Snort++ prompt). We mirror the
/// env override; the default literal is a cite, not a re-fork.
fn prompt() -> String {
    std::env::var("SNORT_PROMPT").unwrap_or_else(|_| "o\")~ ".to_string())
}

/// Report the parsed config record the landed set-ladder wrote. This is the
/// observable face of the CLI leg — what a real `snort` would carry into
/// `Snort::setup`. Printed so the binary is auditable without running the IDS.
fn report(r: &snort3::parser::cmd_line::CmdLineResult) {
    let m = &r.mirror;

    println!("argv tokens consumed : {}", r.count);
    println!("quiet (-q)           : {}", m.log.log_quiet());
    println!(
        "read mode (-r)      : {}",
        (m.run_flags & RUN_FLAG__READ) != 0
    );

    let lua = &m.conf_files.lua_conf;
    if lua.is_empty() {
        println!("config (-c)          : <none>");
    } else {
        println!("config (-c)          : {}", lua);
    }

    if let Some(dc) = m.daq_config.as_ref() {
        if dc.inputs.is_empty() {
            println!("daq inputs (-i)     : <none>");
        } else {
            println!("daq inputs (-i)     : {}", dc.inputs.join(", "));
        }
    }

    let n_src = m.trough.object_list_len();
    if n_src > 0 {
        println!("trough sources       : {}", n_src);
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    // argv[0] is the program name; the ground ArgList walks the FULL argv
    // (including argv[0]), and `parse_cmd_line` expects the same shape.
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();

    let mut world = NullWorld::default();
    let result = parse_cmd_line(&argv_refs, &mut world);

    match result {
        Some(r) => {
            let _ = prompt(); // the SNORT_PROMPT face is carried, not re-printed
            report(&r);
            println!();
            println!("CLI leg complete. Handing off to the packet spine (Snort::setup).");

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
                if let Some(sc) = spine.sc.as_mut() {
                    sc.run_flags |= RUN_FLAG__READ;
                }
            }
            // DEV-033 layer 5: replay the output_flags the CLI parse stored on
            // the mirror (-d => OUTPUT_FLAG__APP_DATA, -X => VERBOSE_DUMP,
            // -C => CHAR_DATA) onto the spine's real SnortConfig, so the
            // dispatch_main_hook LogNetData arm can read conf.output_app_data()
            // (snort_configp.rs :2844). The mirror's -d/-X/-C arms
            // (snort_module.rs :1216/:1332) can only touch the mirror because
            // the parse leg runs against NullWorld; here we copy the bits over.
            if let Some(sc) = spine.sc.as_mut() {
                sc.output_flags = r.mirror.output_flags;
            }
            // Copy the CLI-parsed daq_config (with -i interfaces) to the spine
            // so the live-mode leg can access the interface list.
            if let Some(ref cli_daq) = r.mirror.daq_config {
                spine.daq_config.inputs = cli_daq.inputs.clone();
            }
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
                if let Some(mut sc) = spine.sc.take() {
                    sc.set_log_mode(&mode, &mut spine);
                    spine.sc = Some(sc);
                }
            }
            Snort::setup(&mut spine, argv_refs.len() as i32, &argv_refs);

            // ---- Phase 2: read-mode pcap leg ----
            // If -r was passed, read the pcap files and count packets.
            // This is the minimal read-mode path: no decode/flow/inspector
            // dispatch yet, just "read file, alloc packets, count them".
            let read_mode = (r.mirror.run_flags & RUN_FLAG__READ) != 0;

            // DEV-033 layer 8: stream the read/live envelope legs (Retry queue /
            // ++ [0] / -- [0]) STRAIGHT to stdout so they interleave with the
            // packet dumps in real time — ground's LogMessage writes to stdout
            // live (messages.cc), so the per-file banners land between the
            // packets, not after them. Without this the buffered LogEngine.out
            // face is drained only once at end-of-run (transcript() below),
            // pushing every banner past all the packet output.
            spine.stream_stdout = true;

            // ---- Phase 3: live-mode interface leg ----
            // If -i was passed (and -r was NOT), capture from the interface.
            let live_mode = !read_mode;
            if live_mode {
                // Clone the inputs to avoid borrowing spine while calling capture_live.
                let devices = spine.daq_config.inputs.clone();
                if !devices.is_empty() {
                    for device in devices {
                        println!("Capturing live from interface: {device}");
                        match spine.capture_live(&device, -1, 1000) {
                            Ok(count) => println!("  -> {} packets captured", count),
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
                        println!("Reading trough[{}]: {} ({:?})", i, pro.arg, pro.p_type);

                        // Use SpineWorld::read_pcap_file to read the pcap.
                        // The arg is either a file path or a directory path
                        // depending on SourceType.
                        let path = std::path::Path::new(&pro.arg);
                        if path.is_dir() {
                            // Directory: read all .pcap files in it.
                            match spine.read_pcap_dir(&pro.arg) {
                                Ok((count, files)) => {
                                    total_packets += count;
                                    files_read += files.len();
                                    println!("  -> {} packets from {} files", count, files.len());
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
                                    println!("  -> {} packets", count);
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

                println!("Read complete: {} packets from {} files.", total_packets, files_read);

                // ---- Ground end-of-read DAQStats surfacing ----
                // The ground prints the daq_stats carrier at end-of-read
                // (sfdaq_module.cc :259-:274 fills pcaps/analyzed/received;
                // analyzer.cc :207 rx_bytes). The Rust twin reads the landed
                // DAQStats carrier (packet_manager.rs daq_stats_get, the
                // sfdaq_module.h :88 seat) and surfaces the decode accounting.
                let ds = snort3::protocols::packet_manager::daq_stats_get();
                println!(
                    "  DAQ stats: received={} analyzed={} rx_bytes={}",
                    ds.received, ds.analyzed, ds.rx_bytes
                );
                let s_stats = snort3::protocols::packet_manager::decode_stats_get();
                // Ground get_stats (packet_manager.cc :963-:969) emits the four
                // named counters (stat_names = {total, other, discards,
                // depth_exceeded}, cc :64-:70) then one per-protocol-slot count
                // keyed by the codec name (cc :967-:968). The Rust twin prints
                // the named counters; the per-slot counts ride the codec slots
                // (0=unknown sentinel, 1=eth, 2=ipv4, 3=tcp, 4=udp, 5=icmp4 per
                // codec_manager.rs thread_init — slot 0 is the ground's DEFAULT_CODEC)
                // and are surfaced below.
                println!(
                    "  Decode stats: total_processed={} other_codecs={} discards={} depth_exceeded={}",
                    s_stats[0], s_stats[1], s_stats[2], s_stats[3]
                );
                let codec_names: [(u8, &str); 6] = [
                    (0, "unknown"),
                    (1, "eth"),
                    (2, "ipv4"),
                    (3, "tcp"),
                    (4, "udp"),
                    (5, "icmp4"),
                ];
                let mut slots: Vec<String> = Vec::new();
                for (slot, name) in codec_names {
                    let cnt = s_stats.get(slot as usize + 4).copied().unwrap_or(0);
                    if cnt > 0 {
                        slots.push(format!("{}={}", name, cnt));
                    }
                }
                println!("  Codec slots: {}", slots.join(", "));
            }

            // set_mode() -> snort_main(): the packet loop is WALLED (row 30),
            // so the spine stops at setup and tears the world back down.
            Snort::cleanup(&mut spine);
            println!("Packet spine complete (Snort::setup / Snort::cleanup ran the landed faces).");

            // ---- Tier 1 item 1: the LogEngine stdout drain ----
            // The ground writes the banner / DAQ-config / lifecycle / stats
            // legs straight to stdout (snort.cc :129-:135/:346, stats.cc
            // collect_stats_snapshot).  The Rust LogEngine buffers every leg
            // into LogEngine.out (messages.rs :149-:151); this drain is the
            // stdout face — the transcript() concatenation IS the ground's
            // stdout stream.  (The parity test snort_bin_parity_test.rs pins
            // only exit codes / md5 / line counts — no output-content pins.)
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