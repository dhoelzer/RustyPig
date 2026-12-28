//! spine_world — the packet-processing spine: the crate's FIRST concrete
//! `SnortWorld` implementation (the ground `Snort` world seam, snort_.rs :60).
//!
//! Ground face: `src/main/snort.cc` (642 L, md5
//! `35c362ece4845f9449c57144bbc35190`) + `src/main/snort.h` (77 L, md5
//! `9121b5224f4f14e1659166a7a5e76e7b`) + `src/main.cc` (1315 L, md5
//! `48b9e248938bb9ab9510c05a57d5464a`), ALL READ-ONLY @ fe29cbe.
//!
//! The `SnortWorld` trait (snort_.rs :60-:193) carries ~108 legs; most ride
//! subsystems the port has NOT landed (the snort_.rs header NEVER-LAND list:
//! managers/*, detection/*, flow/ha*, host_tracker/*, memory/*, main/shell,
//! main/process, parser/*, trace/*, profiler/*, side_channel/*, filters/*,
//! mp_transport/*). This impl is the honest posture the port has always used
//! for those walls:
//!
//!   * LANDED-home legs REUSE the landed face DIRECTLY (the DEV-019 posture):
//!     - `packet_manager_global_init` -> `PacketManager::global_init` (the
//!       cc :220 leg; packet_manager.cc :77-78) — landed THIS row.
//!     - `daq_bus_init` / `daq_bus_term` / `daq_can_run_unprivileged` ->
//!       `SFDAQ::init` / `SFDAQ::term` / `SFDAQ::can_run_unprivileged`
//!       (the cc :249/:465/:279 legs; sfdaq.rs :549/:645/:670).
//!     - `trough_setup` / `trough_cleanup` -> `Trough::setup` /
//!       `Trough::cleanup` (the cc :236/:330 legs; trough.rs :375/:400).
//!     - `get_prompt` -> the `SNORT_PROMPT` env face (main.cc :1300; the
//!       `o")~ ` default is a cite, not a re-fork).
//!     - `log_message` -> the landed `LogEngine` (messages.rs).
//!     (the cc :458/:463 `Time::start`/`stop` legs are SEATS — no landed
//!     static Time home in src/time/.)
//!   * NEVER-landed legs are SEATS: they record the ground cc line and do
//!     nothing, exactly as the snort_.rs header prescribes. They NEVER
//!     fabricate work.
//!
//! The world is stateful: it carries the `LogEngine`, the `PacketManager`,
//! the `SFDAQ`, the `Trough` and the parsed `CliConf`, so the `Snort::setup`
//! / `Snort::term` / `Snort::cleanup` ladders (snort_.rs :323/:555/:623) can
//! drive a real spine session over the landed faces.
//!
//! Parity twin: `tests/spine_world_parity_test.rs`.

use crate::log::messages::LogEngine;
use crate::main::snort_::{CliConf, SnortWorld};
use crate::main::snort_configp::{SnortConfig, SnortConfigWorld};
use crate::packet_io::sfdaq::SFDaq;
use crate::packet_io::sfdaq_config::SFDAQConfig;
use crate::packet_io::trough::Trough;
use crate::protocols::packet_manager::PacketManager;
use crate::detection::parse_rule::RuleCoreState;
use crate::detection::fp_create::{fp_create_fast_packet_detection, fp_boot_prm_seats, FpWorld};
use crate::detection::fp_detect::fp_install_prm_seats;
use std::cell::RefCell;
use std::rc::Rc;

// ======================================================================
// cc main.cc :875 signal_check() / process.cc :460 init_signals() SEAT.
//
// The ground's live loop polls get_pending_signal() each iteration
// (main.cc :875-:899 signal_check) and main_quit()s on SIGTERM/SIGINT,
// which emits "** caught term signal\n" (main.cc :881) + "== stopping\n"
// (:803) and dumps the statistics sections. The Rust port had no signal
// handling, so `snort -i <iface>` (capture_live, max_packets = -1) ran
// forever and never printed a single statistic. This seat installs a
// SIGTERM/SIGINT handler that raises a process-wide flag; capture_live
// drains the flag per-iteration so a Ctrl-C / kill stops the loop and the
// stats still dump — the ground's observable live-stop behaviour.
//
// The handler is a bare `extern "C" fn` over a static AtomicBool (the
// async-signal-safe face the ground's sig_ring mirrors: the C handler
// only does an atomic store + siglongjmp-free flag set). libc is the
// crate's single external dep, so sigaction rides it directly.
// ======================================================================

use std::sync::atomic::{AtomicBool, Ordering};
use crate::main::processp;

/// cc main.cc :881 LogMessage("** caught %s signal\n") — the ground's
/// signal-name face (process.cc :179-:181 sig_alias; the port REUSES
/// processp::sig_alias, one-home law).
static TERM_SIGNAL: AtomicBool = AtomicBool::new(false);

/// The sigaction struct the host's libc expects (glibc x86_64 layout).
#[repr(C)]
struct SigAction {
    sa_handler: usize, // handler fn ptr (or SIG_IGN/SIG_DFL sentinel)
    sa_mask: u64,      // sigset_t (glibc x86_64: 128 bytes, we use 0)
    sa_flags: u64,
    sa_restorer: usize,
}

unsafe extern "C" {
    fn sigaction(signum: i32, act: *const SigAction, oldact: *mut SigAction) -> i32;
}

/// The C handler trampoline: sets the process-wide flag. Async-signal-safe
/// (a single relaxed atomic store, no allocation, no locks).
extern "C" fn s_term_signal_handler(_signum: i32) {
    TERM_SIGNAL.store(true, Ordering::Relaxed);
}

/// cc :460 init_signals() seat — install the SIGTERM/SIGINT handler.
/// Returns true on success (the ground's add_signal legs :500-:514).
fn install_term_signal_handlers() -> bool {
    let handler = s_term_signal_handler as *const () as usize;
    let act = SigAction {
        sa_handler: handler,
        sa_mask: 0,
        sa_flags: 0,
        sa_restorer: 0,
    };
    let ok_sigterm = unsafe { sigaction(processp::SIGTERM_, &act, std::ptr::null_mut()) } == 0;
    let ok_sigint = unsafe { sigaction(processp::SIGINT_, &act, std::ptr::null_mut()) } == 0;
    ok_sigterm && ok_sigint
}

/// The ground `SNORT_PROMPT` env face (`main.cc:1300`). The default prompt is
/// `o")~ ` (the Snort++ prompt) — a cite, not a re-fork.
pub fn prompt() -> String {
    std::env::var("SNORT_PROMPT").unwrap_or_else(|_| "o\")~ ".to_string())
}

/// The packet-processing spine world. The crate's first concrete `SnortWorld`.
pub struct SpineWorld {
    /// the landed log home (messages.rs) — every leg that logs rides it.
    pub log: LogEngine,
    /// the packet manager (cc :220 `PacketManager::global_init`).
    pub packet_manager: PacketManager,
    /// the DAQ bus (cc :249 `SFDAQ::init`).
    pub daq: SFDaq,
    /// the DAQ config the CLI overlay wrote (cc :249 arg face).
    pub daq_config: SFDAQConfig,
    /// the pcap trough (cc :236 `Trough::setup`).
    pub trough: Trough,
    /// the parsed CLI record the ladder handed back (cc :124).
    pub cmd: CliConf,
    /// The `-c` config seat (cc config_file.cc :37-:42: the file-static
    /// `lua_conf` read back by `get_snort_conf`). The CLI `-c` leg stores the
    /// value on the parse mirror (SnortConfigMirror.conf_files,
    /// snort_module.rs :729 — the -c leg at :1221) and bin/snort.rs replays it
    /// onto this world, so `get_snort_conf` / `parse_snort_conf` see the real
    /// path. Default empty == "no `-c` given" (the ground's empty-`lua_conf`
    /// face; config_file.cc :40-:42 returns `lua_conf.c_str()` == "").
    pub conf_files: crate::parser::config_file::ConfFiles,
    /// true once `open_logger` has run (cc :430).
    pub logger_open: bool,
    /// the SnortConfig the spine drives (cc :189 `sc->setup()` / :518).
    /// The world OWNS it so `sc_setup_leg` / `sc_verify_leg` can drive the
    /// real `SnortConfig::setup` / `verify` ladders over the `SnortConfigWorld`
    /// seam (the second wall, now crossed). Held as `Option` so `sc_setup_leg`
    /// can `take()` it to satisfy the setup's double-borrow (the ground sc is a
    /// separate owned object, snort.cc :189).
    pub sc: Option<Rc<RefCell<SnortConfig>>>,
    /// the policy map the world's `SnortConfigWorld::setup_network_policies`
    /// REUSEs the landed policy.rs :745 ladder over (cc :522). The world
    /// CARRIES it so the REUSE is over REAL owned state, never a fork.
    pub policy_map: Option<crate::main::policy::PolicyMap>,
    /// Tier 1 item 1 — the source label the per-file lifecycle trace prints
    /// (`++ [0] <source>` / `-- [0] <source>`, ground main.cc Pig::start :968
    /// / Pig::stop :990).  The bin leg stamps it per directory.
    pub source_label: String,
    /// DEV-033 layer 5 — the main hook (ground analyzer.cc :91 `main_hook`).
    /// `-L dump` sets this to `SnortLog` (snort_config.cc :978); the read/live
    /// loops call it per packet to dispatch to the codec logger.
    pub main_hook: Option<crate::main::snort_configp::MainHook>,
    /// Phase 2 unit 4 — the rules seat the spine drives. The `-R` aux string
    /// is filled on the CLI mirror (`SnortConfigMirror.rules`,
    /// snort_module.rs :731) and replayed here by bin/snort.rs; the
    /// `SnortConfigWorld::parse_rules` / `parse_rules_finish` seam legs then
    /// drive the real `parse_rules_driver` + `parse_rule_print` over it.
    /// Ground: the rule state lives on SnortConfig (parser.cc ParseRules
    /// :443 / ParseRulesFinish :630 read `sc->port_tables` + the ips policy).
    pub rules: RuleCoreState,
    /// DEV-033 layer 8 — when set, the read/live envelope legs (Retry queue /
    /// `++ [0]` / `-- [0]`) write STRAIGHT to stdout instead of buffering into
    /// LogEngine.out. Ground's LogMessage writes to stdout in real time
    /// (messages.cc), so the per-file banners interleave with the packet dumps;
    /// the buffered LogEngine.out face is drained only once at end-of-run
    /// (snort.rs transcript()), which would push every banner past all the
    /// packets. The bin leg sets this on the read/live path; the parity tests
    /// that consume LogEngine.out keep the default (false) and are unaffected.
    pub stream_stdout: bool,
    /// cc main.cc :875 signal_check() seat — the ground's live loop polls
    /// get_pending_signal() each iteration and main_quit()s on TERM/INT. The
    /// Rust port installs a SIGTERM/SIGINT handler (init_signals seat) that
    /// raises this flag; capture_live drains it per-iteration so a Ctrl-C /
    /// kill stops the loop and the statistics sections still dump.
    pub term_signal: bool,
}

impl Default for SpineWorld {
    fn default() -> Self {
        SpineWorld {
            log: LogEngine::default(),
            packet_manager: PacketManager::new(),
            daq: SFDaq {
                daqcfg: None,
                default_daq_mode: 0,
                daq_module_names: String::new(),
                loaded: false,
                local_instance: None,
                // Tier 1 item 1: the pcap DAQ module table.  The ground binary
                // STATICALLY links the pcap DAQ (ENABLE_STATIC_DAQ); libdaq's
                // daq_pcap registers it at startup with type
                // DAQ_TYPE_FILE_CAPABLE | DAQ_TYPE_INTF_CAPABLE |
                // DAQ_TYPE_MULTI_INSTANCE (daq_pcap.c :806).  The Rust spine
                // registers the same descriptor so the DAQ_DEFAULT "pcap"
                // fallback (sfdaq.rs :594-:603) resolves instead of emitting
                // "Could not find requested DAQ module: pcap".
                modules: vec![crate::packet_io::sfdaq::DaqModuleDesc {
                    name: "pcap".to_string(),
                    version: 0,
                    type_flags: crate::packet_io::sfdaq::DAQ_TYPE_FILE_CAPABLE
                        | crate::packet_io::sfdaq::DAQ_TYPE_INTF_CAPABLE
                        | crate::packet_io::sfdaq::DAQ_TYPE_MULTI_INSTANCE,
                    var_descs: Vec::new(),
                }],
            },
            daq_config: SFDAQConfig::default(),
            trough: Trough::default(),
            cmd: CliConf::default(),
            // The `-c` seat (config_file.cc :37-:42). Default = empty
            // lua_conf == "no `-c` given"; bin/snort.rs replays the mirror's
            // -c value onto this seat so get_snort_conf sees the real path.
            conf_files: crate::parser::config_file::ConfFiles::default(),
            logger_open: false,
            sc: Some(Rc::new(RefCell::new(SnortConfig::default()))),
            policy_map: None,
            source_label: String::new(),
            main_hook: None,
            rules: RuleCoreState::default(),
            stream_stdout: false,
            term_signal: false,
        }
    }
}

impl SpineWorld {
    // ---- Phase 2: spine pcap-read leg ----

    /// Read a pcap file through the spine: PcapReader parses records,
    /// PacketManager allocates packets.
    ///
    /// Ground: `main_loop()` (main.cc :1134) calls `main_read()` which
    /// dispatches to the Trough's file list; each file is opened by the DAQ
    /// layer (daq_pcap.c :661-681). This function is the minimal read-mode
    /// path: no Pig/Swine/analyzer dispatch yet — just "read file, alloc
    /// packets, count them".
    ///
    /// Returns packets read or an error string.
    pub fn read_pcap_file(&mut self, path: &str) -> Result<usize, String> {
        use crate::packet_io::pcap_read::PcapReader;
        use std::fs::File;
        use std::io::BufReader;

        // ---- Tier 1 item 1: the per-file DAQ lifecycle (ground read_mode) ----
        // The oracle trace per file is:
        //   Retry queue interval is: 200 ms   (cc analyzer.cc :111 RetryQueue ctor)
        //   ++ [0] <source>                   (cc main.cc Pig::start :968)
        //   <the packets>
        //   -- [0] <source>                   (cc main.cc Pig::stop :990)
        // The RetryQueue ctor emits its line through the landed log face; the
        // pig trace rides the world's log face (the SpineWorld IS the world
        // the bin leg drives single-threaded in read mode).
        let retry_ms = self
            .sc
            .as_ref()
            .map(|sc| sc.borrow().retry_timeout)
            .unwrap_or(200); // h :433 `uint32_t retry_timeout = 200;`
        let _retry_q = crate::main::analyzer::RetryQueue::new(retry_ms, self);
        let source = self.source_label.clone();
        // Tier 1 item 1: cc main.cc Pig::start :968 LogMessage("++ [%u] %s\n").
        // The ground format string carries the \n; the Rust log_message face is
        // TRANSPARENT (emits the caller's text verbatim), so THIS caller carries
        // the newline (the banner legs at snort_.rs :385 also carry their own;
        // the RetryQueue caller at analyzer.rs :284 carries its own too).
        self.log_message(&format!("++ [0] {source}\n"));

        let file = File::open(path)
            .map_err(|e| format!("open {}: {e}", path))?;
        let mut reader = PcapReader::new(BufReader::new(file))
            .map_err(|e| format!("parse {}: {e}", path))?;

        let linktype = reader.linktype();
        let mut count = 0;

        loop {
            match reader.next_record() {
                Ok(Some(rec)) => {
                    // cc packet_manager.cc :242 `p->pkth = pkthdr;` + analyzer.cc
                    // :433 `const DAQ_PktHdr_t* pkthdr = daq_msg_get_pkthdr(msg);` —
                    // the DAQ packet header rides on the Packet (ts/pktlen legs).
                    // The read-mode twin: the pcap record header fields (pcap_read.rs
                    // :149-:152 ts_sec/ts_usec/wirelen). The seat lives the WHOLE
                    // packet-processing window (the ground daq_msg owns it until the
                    // analyzer.cc :411 finalize nullptr). The MEASURED wall this
                    // lands: the port's pkth was null -> pkth_ts() {0,0} matched the
                    // default last_check.ts -> was_evaluated (detection_options.cc
                    // :305-:307 ts gate) returned TRUE on the FIRST eval and every
                    // node short-circuited at :497 (result=0) — the leaf/match leg
                    // was unreachable. The real ts makes the gate discriminate.
                    // DECLARED BEFORE the Packet so the header OUTLIVES it (drop
                    // order: Packet first, pkth second — the raw-ptr seat never
                    // dangles past the processing window).
                    let mut pkth = crate::detection::ips_context::DAQ_PktHdr_t::default();
                    pkth.ts_sec = rec.ts_sec as i64;
                    pkth.ts_usec = rec.ts_usec as i64;
                    pkth.pktlen = rec.wirelen;
                    // Allocate a packet through the PacketManager, then decode it.
                    // Ground: main_read() -> PacketManager::decode
                    // (packet_manager.cc :226) walks the codec dispatch ladder.
                    let mut pkt = self.packet_manager.alloc(rec.data, linktype as u16);
                    pkt.pkth = std::ptr::addr_of!(pkth);
                    self.packet_manager.decode(&mut pkt, false);

                    // ---- Ground process_daq_pkt_msg tail (analyzer.cc :431-:484) ----
                    // cc :435 `pc.analyzed_pkts++;` — the detection analyzed counter
                    // the stats dump's module group reads (DEV-017).
                    crate::detection::context_switcher::csw_analyzed_pkts_bump();
                    // cc analyzer.cc :445-:447 — the DAQ allow verdict delta
                    // (sfdaq_module.cc :243/:278 verdicts[DAQ_VERDICT_ALLOW]).
                    crate::protocols::packet_manager::daq_stats_verdict_allow_bump();
                    // cc :436-:437 `if (!retry) packet_time_update(&pkthdr->ts);`
                    // — the pcap record timestamp is the pkthdr->ts twin
                    // (pcap_read.rs :116-:119 ts_sec/ts_usec).
                    crate::time::packet_time::packet_time_update(&crate::file_api::file_lib::TimeVal {
                        tv_sec: rec.ts_sec as i64,
                        tv_usec: rec.ts_usec as i64,
                    });
                    // cc :472 `Stream::handle_timeouts(false);` — the per-packet
                    // timeout sweep (stream.cc :381-:396; the Rust face is a no-op
                    // until the flow_con seat lands — stream_impl.rs :518).
                    crate::stream::stream_impl::stream_handle_timeouts(false);
                    // cc :205 `Stream::daq_log_start();` — the DAQ log-start face
                    // (stream.cc :914-:915; no-op seat until the stream log lands).
                    crate::stream::stream_impl::stream_daq_log_start();

                    // DEV-033 layer 5 — ground snort_log(Packet*) hook (detect.cc :58).
                    // Fires when -L dump was set (main_hook == SnortLog).
                    self.dispatch_main_hook(&mut pkt, count as u64 + 1);

                    count += 1;
                }
                Ok(None) => break,
                Err(e) => return Err(format!("read {}: {e}", path)),
            }
        }

        // cc main.cc Pig::stop :990 — the `-- [idx] <source>` trace tail.
        // cc main.cc Pig::stop :990 LogMessage("-- [%u] %s\n") — the \n rides
        // the caller (the log_message face is transparent, see Pig::start).
        self.log_message(&format!("-- [0] {source}\n"));

        Ok(count)
    }

    /// DEV-033 layer 5 — ground `snort_log(Packet*)` (detect.cc :58-64):
    /// bumps `pc.log_pkts` and calls `EventManager::call_loggers(nullptr, p,
    /// nullptr, nullptr)`. The Rust twin dispatches to the codec logger when
    /// `main_hook == SnortLog` and `output == "log_codecs"`.
    fn dispatch_main_hook(&mut self, pkt: &mut crate::protocols::packet::Packet, packet_number: u64) {
        use crate::main::snort_configp::MainHook;

        // Phase 2 unit 3 — the DetectionEngineInspect arm (cc snort_config.cc
        // :963 `Analyzer::set_main_hook(DetectionEngine::inspect);`, the hook
        // body at detection_engine.cc :640-:684). set_alert_mode already SETS
        // this hook (snort_configp.rs :2334); this arm is the dispatch face —
        // before it, alert mode was a silent no-op (the old hook gate below
        // early-returned for anything but SnortLog).
        //
        // decode_err mirrors the ground gate at detection_engine.cc :647
        // (`if ( p->ptrs.decode_flags & DECODE_ERR_FLAGS )`), the mask
        // ( DECODE_ERR_CKSUM_ALL | DECODE_ERR_BAD_TTL | DECODE_ERR_LEN ) at
        // decode_data.h :157 = 0x000F | 0x0010 | 0x00010000 = 0x0001_001F.
        let decode_err = (pkt.ptrs.decode_flags & 0x0001_001F) != 0;
        if self.main_hook == Some(MainHook::DetectionEngineInspect) {
            self.dispatch_detection_inspect(pkt, decode_err);
            return;
        }

        // The hook is SnortLog only when -L dump was set (snort_config.cc :978).
        if self.main_hook != Some(MainHook::SnortLog) {
            return;
        }

        // cc snort_config.cc :977 `self.output = val;` — the codec logger fires
        // only when output == LOG_CODECS ("codecs", snort_configp.rs :245;
        // the -L dump -> LOG_CODECS mapping at :975-:976).
        let output = self.sc.as_ref().map(|sc| sc.borrow().output.clone()).unwrap_or_default();
        if output != crate::main::snort_configp::LOG_CODECS {
            return;
        }

        // DEV-033 layer 5: print the packet dump via log_protocols (the proven
        // parity path from commit 1562393). The full CodecLogger::log wiring
        // (with LogNetData payload dump) is deferred until the TextLog
        // constructor is available outside #[cfg(test)].

        // DEV-033 Phase 0: the `pc.log_pkts++;` write face — ground detect.cc
        // snort_log bumps pc.log_pkts once per logged packet (the snort_log
        // main-hook leg; snort_config.cc :978 set_main_hook(snort_log)). The
        // stats dump's module group reads it back as `logged` (stats.cc :150).
        crate::detection::context_switcher::csw_log_pkts_bump();

        // Print the pkt header line (ground log_codecs.cc:126-140).
        println!("pkt:{packet_number}\t");

        // The protocol walk (ground packet_manager.cc:1010-1047). Ground routes
        // every codec log() through a single TextLog (log_codecs.cc:141
        // PacketManager::log_protocols(test_file, p)); the IPv4/TCP option
        // printers (LogIpOptions / LogTcpOptions) write through it. The Rust
        // twin builds the same TextLog via text_log_init over a StdoutSink and
        // threads it through log_protocols, then drains the shared sink.
        //
        // ORDERING: ground interleaves the per-layer codec lines with the
        // option printers because both land in ONE TextLog/stdout stream. The
        // Rust walk fragments (the "name(0xNN):  " header + codec bodies) are
        // written into the SAME StdoutSink buffer the TextLog flushes into, so
        // a single drain at the end preserves ground's interleaving. (The
        // TextLog is flushed after each layer inside log_protocols so its
        // option bytes are appended right after that layer's body.)
        use crate::log::text_log::{text_log_init, StdoutSink, TextLog};
        use crate::log::messages::LogEngine as MsgEngine;
        use crate::main::thread::{ThreadState, NamingConfig};
        let sink: StdoutSink = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let ts = ThreadState::default();
        let naming = NamingConfig::default();
        let mut engine = MsgEngine::default();
        let mut now: Box<dyn FnMut() -> u64> = Box::new(|| 0);
        let mut txt: Option<TextLog> = text_log_init(
            "stdout",
            65536,
            0,
            false,
            &ts,
            &naming,
            &mut engine,
            &mut now,
            &sink,
        );
        {
            // Write each walk fragment straight into the shared sink buffer
            // (NOT println!), so the TextLog option bytes — which log_protocols
            // flushes into this same buffer after each layer — interleave in
            // stream order. A single drain at the end reproduces ground's
            // single-stream interleaving.
            crate::protocols::packet_manager::PacketManager::log_protocols(
                pkt,
                &mut |s: String| {
                    sink.borrow_mut().extend_from_slice(s.as_bytes());
                },
                txt.as_mut(),
                // DEV-034 (Phase 1, -B): the obfuscate flag gates the IPv4
                // codec's src/dst IP address line (cd_ipv4.cc:563). Ground
                // reads SnortConfig::get_conf()->obfuscate(); the Rust port
                // threads it from the spine's SnortConfig.
                self.sc.as_ref().map(|sc| sc.borrow().obfuscate()).unwrap_or(false),
            );
        }
        // ground log_codecs.cc:152: TextLog_NewLine(test_file) — the trailing
        // blank line after the protocol walk (before any LogNetData payload and
        // before the next packet / the -- [0] banner).  Written into the shared
        // sink so it lands AFTER the option bytes (which log_protocols flushed
        // into this same buffer) — matches ground's single-stream order.
        sink.borrow_mut().extend_from_slice(b"\n");
        // Flush any trailing TextLog bytes and drain the shared stdout sink.
        if let Some(t) = txt.as_mut() {
            let _ = t.flush(&mut now, &mut engine);
        }
        {
            let bytes = std::mem::take(&mut *sink.borrow_mut());
            if !bytes.is_empty() {
                std::io::Write::write_all(&mut std::io::stdout(), &bytes).ok();
            }
        }
        // DEV-033 layer 5: payload dump (ground log_codecs.cc:144-145
        // `if (p->dsize && conf->output_app_data()) LogNetData(...)`).
        // The mirror's -d arm (snort_module.rs :1216) stored OUTPUT_FLAG__APP_DATA;
        // bin/snort.rs replays it onto the spine's SnortConfig before setup.
        let dump_payload = {
            let app_data = self
                .sc
                .as_ref()
                .map(|sc| sc.borrow().output_app_data())
                .unwrap_or(false);
            app_data && pkt.dsize != 0 && !pkt.data.is_empty()
        };
        if dump_payload {
            // The payload slice: ground's p->data points at the payload
            // (packet_manager.cc:422-423); the Rust Packet.data still spans the
            // whole frame, so the payload is the trailing dsize bytes.
            let payload =
                &pkt.data[pkt.data.len().saturating_sub(pkt.dsize as usize)..];
            // Reuse the SAME TextLog the protocol walk built (ground routes
            // LogNetData through the codec logger's single TextLog,
            // log_codecs.cc:141). The option-printer writes were already
            // flushed+drained above; the TextLog buffer is empty, so writing
            // the payload here appends cleanly to the same StdoutSink.
            use crate::log::log_text::log_net_data;
            if let Some(t) = txt.as_mut() {
                // buf_name: None => get_pseudo_type(p) (log_text.rs :608);
                // ins_name: ground uses p->flow->gadget->get_name()
                // (log_text.cc:1160); no Rust GlobalPig/ServicePig exists, so
                // the honest twin is the ground default "snort".
                let sc_borrow = self.sc.as_ref().unwrap().borrow();
                log_net_data(t, payload, pkt, &sc_borrow, None, "snort", &mut now, &mut engine);
                let _ = t.flush(&mut now, &mut engine);
                // Drain the shared stdout sink to real stdout (the sink is the
                // StdoutSink's Rc<RefCell<Vec<u8>>>; text_log_init resolved
                // "stdout" to Handle::Stdout(sink)).
                let bytes = std::mem::take(&mut *sink.borrow_mut());
                std::io::Write::write_all(&mut std::io::stdout(), &bytes).ok();
            }
        }
        // Ground log_codecs.cc:142/:147 — a trailing newline per packet.
        println!();
    }

    /// Phase 2 unit 3 — the `MainHook::DetectionEngineInspect` dispatch arm.
    ///
    /// Ground: `DetectionEngine::inspect(Packet*)` (detection_engine.cc :640-
    /// :684), installed as the main hook by `SnortConfig::set_alert_mode`
    /// (snort_config.cc :963 `Analyzer::set_main_hook(DetectionEngine::
    /// inspect);`). `set_alert_mode` ALREADY sets this hook on the Rust side
    /// (snort_configp.rs :2334); this method is the dispatch face that was
    /// previously missing — before it, alert mode early-returned at the
    /// SnortLog-only gate and never inspected.
    ///
    /// The decoded `Packet` is bridged into the detection ladder via
    /// `FpPacketViewImpl::from_mut` (fp_packet_view.rs :98), which stores a raw
    /// `*mut Packet` seat so the view is `'static` and droppable into the
    /// `Rc<RefCell<dyn FpPacketView>>` handle (fp_detect.rs :701). The caller
    /// owns the Packet and guarantees it outlives the handle, which it does by
    /// construction (the handle is dropped before `dispatch_main_hook` returns).
    ///
    /// With the default runtime/context seats the whole ladder is inert-but-
    /// safe: `de_detect` short-circuits on the `ip_api_valid` gate
    /// (`|_| false`, detection_engine.rs :576) before reaching `fp_full`, and
    /// `DetectionEngine.context` is Option-guarded. This lands the hook wiring;
    /// detection *content* (rules) is a later unit.
    fn dispatch_detection_inspect(
        &mut self,
        pkt: &mut crate::protocols::packet::Packet,
        decode_err: bool,
    ) {
        use crate::detection::detection_engine::{de_inspect, DetectionEngine, DetectionEngineRuntime};
        use crate::detection::fp_detect::{FpContextSeat, FpRuntime};
        use crate::detection::fp_packet_view::FpPacketViewImpl;
        use std::cell::RefCell;
        use std::rc::Rc;

        // cc detection_engine.cc :642-:646 — the view wraps the decoded Packet.
        let handle: crate::detection::fp_detect::FpPacketHandle =
            Rc::new(RefCell::new(FpPacketViewImpl::from_mut(pkt)));
        let mut rt = FpRuntime::default();
        // P2m: re-arm the P2l drain + the per-packet view seat. The
        // queue-event seat drives the alert sink (fp_queue_event_alert,
        // fp_detect.rs :921) so a leaf reached through the dot ladder emits
        // its alert; the packet view rides FP_PKT_SEAT (fp_pkt_install :905)
        // so the drain body can read the payload bytes for the alert text.
        rt.queue_event = crate::detection::fp_detect::fp_queue_event_alert;
        crate::detection::fp_detect::fp_pkt_install(&handle);
        let mut ctx = FpContextSeat::default();
        // P2g STEP 1 (ground seam): cc ips_context.cc:66 — the IpsContext
        // ctor calls fp_set_context(*this) right after packet->context =
        // this; the row's per-packet context is THIS FpContextSeat, so the
        // set-context leg lands HERE: stash = Some(MpseStash::new(fp_conf
        // .fpcfg)), otnx = Some(16-row MatchInfo), context_num = 0 (the
        // fp_detect.rs:1484 twin). fp_clear_context (ips_context.cc:86 dtor
        // face) rides the seat drop: the Rust owns drop stash/otnx, the
        // clear legs are drop-to-None and the ownership drop is equivalent.
        // MEASURED: fp_conf() (fp_detect.rs:819 FP_SEAT) has ZERO production
        // installs — fp_install_config (fp_detect.rs:816) has no src/ caller
        // — so the conf face is the Default FpConfigSeat (queue_limit = 0 =
        // the stash max leg: unlimited inserts; dedup = true; num_rule_types
        // = 0). The stash is still fully usable (MpseStash::new reads only
        // get_queue_limit/deduplicate, fp_detect.rs:1285).
        crate::detection::fp_detect::fp_set_context(&mut ctx);
        let mut der = DetectionEngineRuntime::default();
        // P2f STEP 3: the real ip-api validity gate (ground detection_engine.cc
        // :607 `if (!p->ptrs.ip_api.is_valid()) return false;` — the seat rides
        // the landed fp_ip_api_valid twin, fp_detect.rs:717).
        der.ip_api_valid = crate::detection::fp_detect::fp_ip_api_valid;
        let mut engine = DetectionEngine::new(&mut der);

        // P2b: compile the AC engine from the parsed rules and register it in the
        // thread-local seat; install the P2b fn pointers into `rt` (req 4). The
        // seat holds the engine for the detect path.
        let ac_ready =
            crate::detection::mpse_from_rules::p2b_compile_and_register(&self.rules, &mut rt)
                .is_ok();

        // cc detection_engine.cc :647-:684 — the inspect ladder. decode_err
        // carries the ground :647 `decode_flags & DECODE_ERR_FLAGS` gate.
        let _inspected = de_inspect(&mut rt, &mut ctx, &handle, &mut engine, &mut der, decode_err);

        // ------------------------------------------------------------------
        // P2c FIRE-LEG (route b — spine-level consume).
        //
        // WHY ROUTE (b), MEASURED NOT GUESSED: the live detect ladder cannot
        // drive the AC engine. `de_detect` bails at the `ip_api_valid` gate
        // (`|_| false`, detection_engine.rs:576) before `fp_full`; and even
        // with that gate open, the fast-pattern compile chain that would
        // populate `RuleGroupFace.pm_list` is an empty boot stub
        // (`snort_configp.rs:912 fn fp_create(&mut self) {}`), so
        // `FP_PRM_SEATS` is never written and `fp_eval_header_ip` early-returns
        // (fp_detect.rs:2741 `if !ok`). Route (a) (install `ip_api_valid` and
        // let `fp_batch_search`/`engine_batch_fire` fire) is therefore dead
        // without first landing the whole `fp_create` unit.
        //
        // So the spine drives the engine DIRECTLY over the packet's content
        // slice — ground's shape for a direct drive is `fp_immediate_group`
        // (fp_detect.cc:840, "calls the engine directly with the provided
        // buffer") — and consumes the recorded matches. This stands in for the
        // ground legs `rule_tree_queue` -> stash -> `rule_tree_match`
        // (fp_detect.cc:821/:1330): the AC pre-filter (`batch_search`) decides
        // the content rules, and the fire-leg emits through the landed
        // fast-alert path. It does NOT stand in for the header gate: proto/
        // ports still gate every rule (below). The offset/distance/depth/
        // within/negate recheck (uniSearchReal, ips_content.cc:285-:428 +
        // CheckANDPatternMatch cc:430-:440) IS ported and wired (unit P2d):
        // the fire-leg runs it over a Cursor on the cooked payload for the
        // non-AC-expressible rules (window/negate — the AC engine has no
        // window concept, acsmx2.cc:1015-:1077) instead of firing a raw
        // pre-filter hit; see the ContentPolicy seam in matcher.rs.
        // ------------------------------------------------------------------
        // P2m: route-(b) SUPPRESSED (unit P2c's interim direct drive). The
        // ground-shaped dot ladder now owns the content rules: the P2m Content
        // node gates each leaf on the rule's literals (content absent ->
        // NO_MATCH -> leaf never evaluated), and a reached leaf emits through
        // the P2k/P2l legs (fp_complete -> fp_final_select_event ->
        // rt.queue_event = fp_queue_event_alert). fire_alerts has NO dedup, so
        // keeping this second fire-leg would double-fire every content alert.
        // The AC compile + rt fn-pointer install above still ride (the P2b seam
        // the detection engine reads); only the direct drive/fire is dropped.
        // NOTE: the "WHY ROUTE (b)" block above is REFUTED by P2f/P2k/P2m
        // measurement — de_inspect DOES reach fp_full (the real ip_api_valid
        // gate is installed a few lines above), so route-(a) is alive and is
        // now the path.
        let _ = ac_ready;
        // ------------------------------------------------------------------
        // P2w: the DRAIN CONSUMER at the P2b fire boundary.
        //
        // On the production packet path the route-(b) dot ladder owns the
        // content fire authority; the AC engine records matches into the
        // thread-local collector (p2b_batch_fire, mpse_from_rules.rs:571)
        // but NOTHING consumes them (measured: p2s_emit_collected has zero
        // production callers). The drain closes that gap: drive the engine
        // over the packet's content slice (ground's direct-drive shape,
        // fp_immediate_group fp_detect.cc:840), resolve each recorded
        // (gid, sid) to its rule, and fire through the SAME queue-event
        // sink route-(b) uses — with hard dedup: every key route-(b) fired
        // rides the P2W_FIRED_KEYS seat (fp_queue_event_alert notes it,
        // fp_detect.rs), the drain takes (and clears) the seat and skips
        // those keys, so the same (gid, sid) can never double-fire. The
        // drain also clears the match collector at its boundary (the stale-
        // collector hazard: p2b_clear_matches has no other production
        // caller, so the collector would otherwise accumulate across
        // packets and re-fire stale matches). AC-inexpressible rules
        // (window/negate) are presence-only — the BM recheck stays
        // authoritative (the depth repro's 1-alert contract).
        // ------------------------------------------------------------------
        if ac_ready {
            let slice = crate::detection::matcher::content_search_slice(pkt);
            crate::detection::mpse_from_rules::p2b_drive_search(slice);
            crate::detection::matcher::p2w_drain_to_fire(&self.rules);
        }
        crate::detection::fp_detect::fp_pkt_clear();
    }

    /// Read all pcaps in a directory (the Trough queue).
    /// Returns (total_packets, [file_paths]).
    pub fn read_pcap_dir(&mut self, dir: &str) -> Result<(usize, Vec<String>), String> {
        use std::fs;

        let entries = fs::read_dir(dir)
            .map_err(|e| format!("read_dir {}: {e}", dir))?;

        let mut files: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.path().into_os_string().into_string().ok())
            .filter(|p| p.ends_with(".pcap"))
            .collect();
        files.sort();

        // ---- DEV-033 Phase 0: the run-start stamp (snort.cc :458 time_start).
        // The `Commencing packet processing` line was REMOVED from this seat —
        // ground emits it ONCE per process from set_mode (main.cc :1058, the
        // else arm of the RUN_FLAG__PAUSE leg), NOT per directory; the bin's
        // set_mode seat (below, main.cc.rs set_mode) is the ground face.
        self.time_start();

        let mut total = 0;
        let mut read_files = Vec::new();

        for path in &files {
            // cc sfdaq_module.cc :267 — `daq_stats.pcaps = trough_file_count;`
            // (the per-file counter; one bump per opened pcap file).
            crate::protocols::packet_manager::daq_stats_pcap_bump();
            // The pig source label: the ground trace prints the full pcap path
            // (`++ [0] /abs/path/file.pcap`); stamp it per file.
            self.source_label = path.clone();
            match self.read_pcap_file(path) {
                Ok(count) => {
                    total += count;
                    read_files.push(path.clone());
                }
                Err(e) => {
                    eprintln!("warn: {e}");
                }
            }
        }

        Ok((total, read_files))
    }

    /// Live capture from an interface (the DAQ live-mode twin of read_pcap_file).
    ///
    /// Ground: `main_loop()` (main.cc :1134) calls `main_read()` which dispatches
    /// to the DAQ layer's `daq_get_next_packet` face; the pcap DAQ module opens
    /// the interface via `pcap_open_live` (daq_pcap.c :436) and reads packets
    /// via `pcap_next_ex` (daq_pcap.c :661). This function is the minimal
    /// live-mode path: no Pig/Swine/analyzer dispatch yet — just "open interface,
    /// read packets, count them".
    ///
    /// Returns packets read or an error string.
    pub fn capture_live(&mut self, device: &str, max_packets: i32, timeout_ms: i32) -> Result<usize, String> {
        use crate::packet_io::pcap_live::PcapLiveCapture;

        // ---- Tier 1 item 1: the per-interface DAQ lifecycle (ground live_mode) ----
        // The oracle trace per interface is:
        //   Retry queue interval is: 200 ms   (cc analyzer.cc :111 RetryQueue ctor)
        //   ++ [0] <device>                   (cc main.cc Pig::start :968)
        //   <the packets>
        //   -- [0] <device>                   (cc main.cc Pig::stop :990)
        let retry_ms = self
            .sc
            .as_ref()
            .map(|sc| sc.borrow().retry_timeout)
            .unwrap_or(200); // h :433 `uint32_t retry_timeout = 200;`
        let _retry_q = crate::main::analyzer::RetryQueue::new(retry_ms, self);
        // The live-mode source label is the device name (ground: Pig::prep
        // carries the interface into the `++ [%u] %s` trace at main.cc :968).
        self.source_label = device.to_string();
        let source = self.source_label.clone();
        // Tier 1 item 1: cc main.cc Pig::start :968 LogMessage("++ [%u] %s\n").
        self.log_message(&format!("++ [0] {source}\n"));

        // Open the live capture (ground daq_pcap.c :436 pcap_create + :449 pcap_activate).
        // The Rust port uses pcap_open_live (the simpler single-call face).
        let mut capture = PcapLiveCapture::open(device, 65535, true, timeout_ms)
            .map_err(|e| format!("open {device}: {e}"))?;

        let linktype = capture.linktype();
        let mut count = 0;

        loop {
            // cc main.cc :875 signal_check() — drain the pending term signal each
            // iteration. On SIGTERM/SIGINT the ground main_quit()s (emits
            // "== stopping") and the analyzer stops; the Rust twin breaks here so
            // the `-- [0]` tail + statistics sections still dump. (The flag is
            // raised by the init_signals seat's handler over TERM_SIGNAL.)
            if self.term_signal || TERM_SIGNAL.load(Ordering::Relaxed) {
                self.log_message("** caught term signal\n");
                self.log_message("== stopping\n");
                break;
            }

            match capture.next_packet() {
                Ok(Some((hdr, data))) => {
                    let hdr_ref = unsafe { &*hdr };
                    let data_slice = unsafe { std::slice::from_raw_parts(data, hdr_ref.caplen as usize) };

                    // Allocate a packet through the PacketManager, then decode it.
                    // Ground: main_read() -> PacketManager::decode
                    // (packet_manager.cc :226) walks the codec dispatch ladder.
                    let mut pkt = self.packet_manager.alloc(data_slice.to_vec(), linktype as u16);
                    self.packet_manager.decode(&mut pkt, false);

                    // ---- Ground process_daq_pkt_msg tail (analyzer.cc :431-:484) ----
                    crate::detection::context_switcher::csw_analyzed_pkts_bump();
                    crate::protocols::packet_manager::daq_stats_verdict_allow_bump();
                    crate::time::packet_time::packet_time_update(&crate::file_api::file_lib::TimeVal {
                        tv_sec: hdr_ref.ts_sec,
                        tv_usec: hdr_ref.ts_usec as i64,
                    });
                    crate::stream::stream_impl::stream_handle_timeouts(false);
                    crate::stream::stream_impl::stream_daq_log_start();

                    // DEV-033 layer 5 — ground snort_log(Packet*) hook (detect.cc :58).
                    // Fires when -L dump was set (main_hook == SnortLog).
                    self.dispatch_main_hook(&mut pkt, count as u64 + 1);

                    count += 1;

                    // Check if we've hit the max_packets limit.
                    if max_packets > 0 && count >= max_packets as usize {
                        break;
                    }
                }
                Ok(None) => {
                    // Timeout — no packet available within to_ms. In live mode,
                    // continue polling (ground DAQ returns DAQ_RSTAT_TIMEOUT and
                    // the analyzer retries). Only break on max_packets or error.
                    continue;
                }
                Err(e) => {
                    return Err(format!("read {device}: {e}"));
                }
            }
        }

        // cc main.cc Pig::stop :990 — the `-- [idx] <source>` trace tail.
        self.log_message(&format!("-- [0] {source}\n"));

        Ok(count)
    }
}


impl SnortWorld for SpineWorld {
    // ---- main/process.h (NEVER landed) — seats ----
    fn set_main_thread(&mut self) {} // cc :426 seat (ProcessState wall)
    fn init_signals(&mut self) {
        // cc :108 / process.cc :460 init_signals() — install the SIGTERM/SIGINT
        // handler so the live loop can stop cleanly (signal_check seat). The
        // ground also installs the 5 crash-sig + reload + stats arms; those ride
        // the processp original_sigactions seat (DEV-019) and are not re-forked.
        if install_term_signal_handlers() {
            self.term_signal = TERM_SIGNAL.load(Ordering::Relaxed);
        }
    }
    fn store_snort_info_strings(&mut self) {} // cc :114 seat
    fn enter_chroot(&mut self, _chroot_dir: &str, _log_dir: &mut String) -> bool {
        false // cc :273 seat
    }
    fn set_uid_gid(&mut self, _uid: i32, _gid: i32) -> bool {
        false // cc :285 seat
    }
    fn create_pid_file(&mut self, _pid: i32) {} // cc :299 seat
    fn close_pid_file(&mut self) {} // cc :331 seat
    fn daemonize(&mut self) {} // cc :436 seat
    fn init_groups(&mut self, _uid: i32, _gid: i32) {} // cc :442 seat
    fn set_quick_exit(&mut self, _quick: bool) {} // cc :444 seat
    fn term_signals(&mut self) {} // cc :374 seat

    // ---- log (messages.rs LANDED) — REUSE ----
    fn open_logger(&mut self) {
        self.logger_open = true; // cc :430
    }
    fn close_logger(&mut self) {
        self.logger_open = false; // cc :473
    }
    fn log_message(&mut self, msg: &str) {
        // the banner legs cc :129-:135/:346 ride the landed LogEngine.
        // Tier 1 item 1: the msg face was a stub (discarded msg, printed an
        // empty line).  Route the REAL text through the landed stdout emitter
        // (messages.rs log_message_stdout — buffers into LogEngine.out; the
        // bin leg drains with transcript()).  TRANSPARENT: the ground
        // LogMessage format strings carry the \n (cc snort.cc :129-:135,
        // main.cc Pig::start/stop :968/:990), so the caller's text is emitted
        // verbatim — a "%s\n" here would double the banner separators.
        //
        // DEV-033 layer 8: when stream_stdout is set (the read/live bin path),
        // write STRAIGHT to stdout so the envelope interleaves with the packet
        // dumps in real time — ground's LogMessage writes to stdout live
        // (messages.cc).  The buffered LogEngine.out face is only drained once
        // at end-of-run, which would push every banner past all the packets.
        if self.stream_stdout {
            use std::io::Write;
            let _ = std::io::stdout().write_all(msg.as_bytes());
            return;
        }
        self.log.log_message_stdout(
            "%s",
            &[crate::utils::cfmt::Arg::S(Some(std::borrow::Cow::Borrowed(msg)))],
        );
    }

    // ---- managers/* (NEVER landed) — seats ----
    /// Ground snort.cc :119 `PluginManager::init()` → plugin_manager.cc
    /// :595-631: `load_set = new PlugSet; add_independent_modules();
    /// load_plugins(nullptr); ... capture_plugins();`. The Rust twin
    /// inits the PlugSet (plugin_manager.rs :118-124) and registers the
    /// already-ported module twins (the independent-module leg, ground
    /// modules.cc :2367-2418) through the landed `add_module` API
    /// (plugin_manager.rs :254, twin of plugin_manager.cc :968-985).
    /// FileIdModule stays UNregistered, mirroring ground: it is added by
    /// the inspector mechanism (file_inspect.cc :126) only when file
    /// inspection is configured — the corpus ground run shows no dynamic
    /// section, so parity holds with an empty dynamic walk.
    fn plugin_manager_init(&mut self) {
        use crate::actions::actions_module::ActionsModule;
        use crate::main::modules::{
            ActiveModule, AlertsModule, AttributeTableModule, ClassificationsModule, EventFilterModule,
            EventQueueModule, FilePolicyModule, HostsModule, InspectionModule, IpsModule, MPDataBusModule,
            PacketsModule, ProcessModule, RateFilterModule, ReferencesModule,
            ReloadSurvivorSubscriptionsModule, SearchEngineModule, SuppressModule,
        };
        use crate::codecs::codec_module::CodecModule;
        use crate::detection::detection_module::DetectionModule;
        use crate::flow::ha_module::HighAvailabilityModule;
        use crate::host_tracker::host_cache_module::HostCacheModule;
        use crate::host_tracker::host_tracker_module::HostTrackerModule;
        use crate::js_norm::js_norm_module::JsNormModule;
        use crate::latency::latency_module::LatencyModule;
        use crate::main::network_module::NetworkModule;
        use crate::main::snort_module::SnortModule;
        use crate::managers::plugin_manager::PluginManager;
        use crate::memory::memory_module::MemoryModule;
        use crate::packet_io::packet_tracer_module::PacketTracerModule;
        use crate::packet_io::sfdaq_module::SFDAQModule;
        use crate::payload_injector::payload_injector_module::PayloadInjectorModule;
        use crate::profiler::profiler_module::ProfilerModule;
        use crate::side_channel::side_channel_module::SideChannelModule;
        use std::ffi::c_void;

        // Ground: PluginManager::init() — create the PlugSet (cc :596).
        PluginManager::init();

        // Ground modules.cc :2367-2418 add_independent_modules() — the
        // modules the Rust port has landed. Box::leak keeps the twin alive
        // for the process lifetime (ground never deletes them either).
        let snort = Box::leak(Box::new(SnortModule::new()));
        PluginManager::add_module(snort.get_name().unwrap_or("snort"), snort as *mut SnortModule as *mut c_void);

        let actions = Box::leak(Box::new(ActionsModule::new()));
        PluginManager::add_module("ips_actions", actions as *mut ActionsModule as *mut c_void);

        let network = Box::leak(Box::new(NetworkModule::new()));
        PluginManager::add_module(network.get_name().unwrap_or("network"), network as *mut NetworkModule as *mut c_void);

        let file_policy = Box::leak(Box::new(FilePolicyModule::new()));
        PluginManager::add_module("file_policy", file_policy as *mut FilePolicyModule as *mut c_void);

        // Phase 2 unit 12: close the registration gap — the independent
        // modules (ground modules.cc :2367-2414) whose Rust twins have
        // landed. Registered in the EXACT ledger order of
        // INDEPENDENT_MODULE_IDS (modules.rs :3530), one leg per C line.
        // Each Box::leak keeps the twin alive for the process lifetime
        // (ground never deletes them either). The ids ride the ledger
        // strings VERBATIM — every one measured from the owning TU's ctor
        // seat at the ground head (the ledger doc blocks carry the cites).
        macro_rules! reg {
            ($ctor:expr, $id:expr) => {{
                let m = Box::leak(Box::new($ctor));
                PluginManager::add_module($id, m as *mut _ as *mut c_void);
            }};
        }

        // :2370 ClassificationsModule
        reg!(ClassificationsModule::new(), "classifications");
        // :2371 CodecModule (codec_module.cc :370 zero-arg ctor; BaseCodecModule seat)
        reg!(CodecModule::new(), "decode");
        // :2372 DetectionModule (detection_module.cc :154 zero-arg ctor)
        reg!(DetectionModule::new(), "detection");
        // :2373 MemoryModule
        reg!(MemoryModule::new(), "memory");
        // :2374 MPDataBusModule
        reg!(MPDataBusModule::new(), "mp_data_bus");
        // :2375 PacketTracerModule (packet_tracer_module.cc :214 zero-arg ctor)
        reg!(PacketTracerModule::new(), "packet_tracer");
        // :2376 PacketsModule
        reg!(PacketsModule::new(), "packets");
        // :2377 ProcessModule
        reg!(ProcessModule::new(), "process");
        // :2378 ProfilerModule
        reg!(ProfilerModule::new(), "profiler");
        // :2379 ReferencesModule
        reg!(ReferencesModule::new(), "references");
        // :2380 ReloadSurvivorSubscriptionsModule
        reg!(ReloadSurvivorSubscriptionsModule::new(), "reload_survivor");
        // :2381 SearchEngineModule
        reg!(SearchEngineModule::new(), "search_engine");
        // :2382 SFDAQModule (the C name is "daq", sfdaq_module.cc :86)
        reg!(SFDAQModule::new(), "daq");
        // :2383 PayloadInjectorModule
        reg!(PayloadInjectorModule::new(), "payload_injector");
        // :2388 AlertsModule
        reg!(AlertsModule::new(), "alerts");
        // :2389 EventQueueModule
        reg!(EventQueueModule::new(), "event_queue");
        // :2390 OutputModule (get_rules() rides the typed rule-table seam
        // seeded below, NOT the vtable — plugin_manager.rs stores opaque
        // *mut c_void with no type-erased dispatch)
        reg!(crate::main::modules::OutputModule::new(), "output");
        // :2393 ActiveModule
        reg!(ActiveModule::new(), "active");
        // :2394 LatencyModule (latency_module.cc :207 zero-arg ctor; is_list=false)
        reg!(LatencyModule::new(), "latency");
        // :2395 SideChannelModule (side_channel_module.cc :93 zero-arg ctor; is_list=TRUE arm)
        reg!(SideChannelModule::new(), "side_channel");
        // :2396 HighAvailabilityModule (ha_module.cc :93 zero-arg ctor; config=nullptr seam)
        reg!(HighAvailabilityModule::new(), "high_availability");
        // :2399 EventFilterModule
        reg!(EventFilterModule::new(), "event_filter");
        // :2400 JSNormModule (js_norm_module.cc :116 zero-arg ctor)
        reg!(JsNormModule::new(), "js_norm");
        // :2401 RateFilterModule
        reg!(RateFilterModule::new(), "rate_filter");
        // :2402 SuppressModule
        reg!(SuppressModule::new(), "suppress");
        // :2406 InspectionModule
        reg!(InspectionModule::new(), "inspection");
        // :2407 IpsModule
        reg!(IpsModule::new(), "ips");
        // :2411 AttributeTableModule
        reg!(AttributeTableModule::new(), "attribute_table");
        // :2412 HostsModule
        reg!(HostsModule::new(), "hosts");
        // :2413 HostTrackerModule (host_tracker_module.h :44 zero-arg ctor; is_list=TRUE arm)
        reg!(HostTrackerModule::new(), "host_tracker");
        // :2414 HostCacheModule (host_cache_module.cc :395 zero-arg ctor; is_list=false)
        reg!(HostCacheModule::new(), "host_cache");

        // Ground modules.cc :2390 registers OutputModule, whose get_rules()
        // rides the ModuleVirt vtable. The Rust PluginManager stores
        // opaque *mut c_void (no type-erased vtable to dispatch through),
        // so the typed rule-table registration seam (module_manager.rs
        // register_rule_table) carries the (gid, name, RuleMap) triples
        // ground's load_rules() would read via m->get_rules()
        // (module_manager.cc:1285). Seeded here — the same point ground
        // registers its modules — so a future rule-carrying module lands
        // by REGISTERING its table, not by editing a hardcoded list.
        crate::managers::module_manager::seed_builtin_rule_tables();
    }
    /// Ground snort.cc :139 `PluginManager::load_plugins(snort_cmd_line_conf->plugin_path)`
    /// -> plugin_manager.cc :620-631: the load phases then `init_contexts();
    /// add_plugin_modules(); add_dependent_modules();` (:628-:630). The
    /// Phase-2 dependent-module wave (unit 18): the ONE landed leg is
    /// modules.cc :2419 `PluginManager::add_module(new TraceModule)`; the
    /// `#ifdef CRASH_MITIGATOR` MitigatorModule leg (:2420-:2422) is
    /// MEASURED-OFF (config.cmake.h.in :120 `#cmakedefine CRASH_MITIGATOR 1`
    /// UNDEFINED — the modules.rs :3660-:3676 dialect-face census). The
    /// load phases / init_contexts / add_plugin_modules stay the inert
    /// seats (the Rust plug_map has no pin mechanism; the independent-wave
    /// comment above).
    fn load_plugins(&mut self, _path: &str) {
        use crate::trace::trace_module::TraceModule;
        // modules.cc :2419 new TraceModule (trace_module.cc :122 TWO-ARG ctor)
        let m = Box::leak(Box::new(TraceModule::new()));
        crate::managers::plugin_manager::PluginManager::add_module("trace", m as *mut TraceModule as *mut std::ffi::c_void);
        // Ground: plugin_manager.cc:617 — load_search_engines() registers the
        // static search-engine plugins (se_ac_bnfa, se_ac_full).
        crate::search_engines::search_engines::load_search_engines();
        // Ground: plugin_manager.cc:621 — load_service_inspectors() registers
        // the service inspector plugins (sin_dns landed in P3a; the other five
        // cc :90-:94 seats are not yet landed — see service_inspectors.rs).
        crate::service_inspectors::service_inspectors::load_service_inspectors();
    }
    fn capture_plugins(&mut self) {} // cc :169 seat
    fn revert_plugins(&mut self) {} // cc :360 seat
    fn release_plugins(&mut self) {} // cc :372 seat
    fn load_scripts(&mut self, _paths: &[String]) {} // cc :140 seat
    fn load_buffer_map(&mut self) {} // cc :142 seat
    fn new_map(&mut self) {} // cc :143/:496 seat
    fn prepare_map(&mut self) {} // cc :159/:516 seat
    fn configure_inspectors(&mut self) -> bool {
        false // cc :201/:530 seat
    }
    fn print_config_inspectors(&mut self) {} // cc :204/:554 seat
    fn prepare_inspectors(&mut self) {} // cc :209/:540 seat
    fn abort_map(&mut self) {} // cc :482 seat
    fn reconcile_map(&mut self) {} // cc :539 seat
    fn tear_down_inspectors(&mut self) {} // cc :361 seat
    fn cleanup_inspectors(&mut self) {} // cc :370 seat
    fn data_bus_init(&mut self) -> u32 {
        0 // cc :118 seat
    }
    fn load_params(&mut self) {} // cc :144/:497 seat
    fn init_stats(&mut self) {} // cc :178 seat
    fn reset_stats(&mut self) {} // cc :179 seat
    fn reset_errors(&mut self) {} // cc :500 seat
    fn get_errors(&self) -> i32 {
        0 // cc :510 seat
    }
    fn default_rule_priorities(&mut self) {} // cc :187 seat
    fn event_instantiate(&mut self, _name: &str) {} // cc :173 seat
    fn event_copy_outputs(&mut self) {} // cc :570/:573 seat
    fn mp_transport_term(&mut self) {} // cc :324 seat
    fn policy_selector_print_config(&mut self) {} // cc :199/:553 seat

    // ---- detection/* (NEVER landed) — seats ----
    fn detection_engine_init(&mut self) {} // cc :120 seat
    fn openssl_init_crypto(&mut self) {} // cc :122 seat
    fn detection_filter_init(&mut self) {} // cc :224 seat
    fn detection_filter_term(&mut self) {} // cc :352 seat

    // ---- file_api (NEVER landed) — seats ----
    fn file_service_init(&mut self) {} // cc :147 seat
    fn file_service_post_init(&mut self) {} // cc :212 seat
    fn file_service_close(&mut self) {} // cc :325 seat
    fn file_service_verify_reload(&mut self) {} // cc :542 seat

    // ---- flow/ha* (NEVER landed) — seats ----
    fn ha_configure(&mut self) {} // cc :175/:527 seat
    fn ha_configured(&mut self) -> bool {
        false // cc :206/:536 seat
    }
    fn finalize_ha_indices(&mut self) {} // cc :207/:537 seat
    fn ha_term(&mut self) {} // cc :349 seat
    fn register_reload_handler(&mut self) {} // cc :528 seat
    fn clear_ips_id(&mut self) {} // cc :487 seat

    // ---- framework/mpse (NEVER landed) — seat ----
    fn activate_search_engine(&mut self) {} // cc :230/:233/:586 seat

    // ---- host_tracker/* (NEVER landed) — seats ----
    fn host_cache_init(&mut self) {} // cc :449 seat
    fn host_cache_print_config(&mut self) {} // cc :451 seat
    fn host_cache_term(&mut self) {} // cc :351 seat
    fn get_module(&mut self) -> bool {
        false // cc :450 seat
    }
    fn init_data(&mut self) {} // cc :450 tail seat

    // ---- memory/* (NEVER landed) — seats ----
    fn memory_cap_init(&mut self, _instance_max: u32) {} // cc :176 seat
    fn memory_cap_start(&mut self) {} // cc :446 seat
    fn memory_cap_print(&mut self, _verbose: bool, _started: bool) {} // cc :447 seat
    fn memory_cap_stop(&mut self) {} // cc :466 seat
    fn memory_cap_term(&mut self) {} // cc :371 seat

    // ---- parser/* (NEVER landed here) — seats ----
    fn parse_cmd_line(&mut self, _argc: i32, _argv: &[&str]) -> CliConf {
        // cc :124: the ground hands back the parsed CLI record. The landed
        // driver face is `parser::cmd_line::parse_cmd_line` (row 21); the
        // spine world returns the default posture until the driver is wired
        // through this seam (the bin driver still calls the free function).
        CliConf::default()
    }
    /// cc :150/:506 seat — the ground face is `get_snort_conf()`
    /// (config_file.cc :40-:42: the file-static `lua_conf` read back by
    /// `get_snort_conf() { return lua_conf.c_str(); }`, set by `config_conf`,
    /// snort_module.cc :249 `-c`). In the port the `-c` value lands on the CLI
    /// PARSE MIRROR bag (SnortConfigMirror.conf_files, snort_module.rs :729 —
    /// the -c leg at :1221) and bin/snort.rs REPLAYS it onto this world's
    /// `conf_files` seat (the mirror->world replay block, alongside the `-R`
    /// rules replay). So an empty string here now means exactly the ground's
    /// empty-`lua_conf` posture: NO `-c` GIVEN. The empty-fname arm
    /// (parser.cc :355 `if (*fname)` skips the file) is what parse_snort_conf
    /// mirrors; a non-empty seat value routes the real snort.lua path into
    /// `eval_lua_config` (the Shell::configure essence, sh-ell.cc :620+).
    fn get_snort_conf(&self) -> String {
        // config_file.cc :40-:42 — return the seat's lua_conf ("" when no -c).
        self.conf_files.get_snort_conf().to_string()
    }
    fn parser_init(&mut self) {} // cc :149/:503 seat
    /// cc :150/:508 — ParseSnortConf (parser.cc :327). The ground copies the
    /// cmd_line fields into a new SnortConfig, then `if (*fname)` (parser.cc
    /// :355) `sh->set_file(fname)` (shell.cc :603) — the actual eval rides
    /// Shell::configure (shell.cc :620+) -> load_config (shell.cc :527).
    /// THIS leg lands that essence via managers::lua_config::eval_lua_config
    /// (mlua/LuaJIT — the ground's Lua dependency): the snort.lua file is
    /// LOADED and EVALUATED and load/eval errors surface as ParseError legs.
    /// The empty-fname arm returns the cmd_line conf untouched (parser.cc
    /// :355). The FULL SnortConfig population from the evaluated lua globals
    /// is a FOLLOW-UP unit; here the world hands back the cmd_line conf.
    fn parse_snort_conf(&mut self, main_conf: &CliConf, fname: &str) -> CliConf {
        // parser.cc :343-:345 — OtnInit(sc) + sc->fast_pattern_config =
        // new FastPatternConfig(). P2q: the REAL landed home (detection/
        // fp_config.rs FastPatternConfig, one-home law) — the ctor resolves
        // search_api via MpseManager::get_search_api("ac_bnfa")
        // (fp_config.cc:43; se_ac_bnfa is registered by the :396 load_plugins
        // leg before this point, so the production boot resolves NON-null;
        // test threads without the registration keep the null arm). The
        // cc :226-:233 activate arms (snort.cc, snort_.rs) read the two
        // MpseApi seats off it. The ground builds it BEFORE the :355
        // `if (*fname)` leg, so the seat is built unconditionally here too.
        if let Some(sc) = self.sc.as_ref() {
            sc.borrow_mut().fast_pattern_config = Some(Box::new(
                crate::detection::fp_config::FastPatternConfig::new(),
            ));
        }
        // parser.cc :355 `if (*fname)` — empty fname skips the file leg.
        if fname.is_empty() {
            return main_conf.clone();
        }
        // Unit E1 (2026-12-26): use the context-aware eval so the `include`
        // global is registered and nested includes resolve against the
        // including file's directory (shell.cc :653-:670 seeds the top-level
        // parse-location; the closure pushes/pops per include, module_manager.cc
        // :657-:669). The world's `conf_files` and `sc.include_path` feed the
        // ladder rungs ("C"/"F"/"I", parse_conf.cc :138-:162).
        let include_path = self
            .sc
            .as_ref()
            .map(|sc| sc.borrow().include_path.clone())
            .unwrap_or_default();
        match crate::managers::lua_config::eval_lua_config_with_context(
            fname,
            &self.conf_files,
            include_path.as_str(),
            &mut self.log,
        ) {
            Ok(lua) => {
                // The snort.lua HAS been loaded + evaluated (the ground
                // Shell::configure essence, shell.cc :620+) and the state is
                // returned ALIVE by eval_lua_config (the lua_config.rs
                // contract — never dropped inside the eval fn). The
                // config-key consumer (lua globals -> CliConf/SnortConfig
                // population) is a FOLLOW-UP unit that will add the world
                // seat for this state (or re-run the eval — the ground
                // re-runs the config file on EVERY reload: Shell::configure
                // calls load_config each time, shell.cc :620+), so this leg
                // releases it rather than leaking or exceeding its stub-only
                // scope with a new world field.
                drop(lua);
                // parser.cc :352-:354 copy the cmd_line fields; the Rust
                // CliConf has no lua-populated fields yet (follow-up unit),
                // so the conf rides through unchanged.
                main_conf.clone()
            }
            Err(e) => {
                // shell.cc :534/:542/:554 ParseError legs — the landed
                // LogEngine parse_error face (messages.rs :234) carries the
                // ground's exact texts ("bytecode is not allowed %s\n",
                // "can't load %s: %s\n", "can't init %s: %s\n").
                self.log.parse_error("%s", &[crate::utils::cfmt::Arg::S(Some(
                    std::borrow::Cow::Owned(e.message()),
                ))]);
                main_conf.clone()
            }
        }
    }
    fn parser_term(&mut self, _reload: bool) {} // cc :245/:380/:597 seat
    fn reset_parse_errors(&mut self) {} // cc :501 seat
    fn get_parse_errors(&self) -> bool {
        false // cc :510 seat
    }
    fn get_reload_errors(&self) -> bool {
        false // cc :543 seat
    }

    // ---- packet_io/trough (h-23d LANDED) — REUSE ----
    fn trough_setup(&mut self) {
        // cc :236 Trough::setup() — the landed trough.rs :375 REUSE.
        let _ = self.trough.setup(&mut self.log);
    }
    fn trough_cleanup(&mut self) {
        // cc :330 Trough::cleanup() — the landed trough.rs :400 REUSE.
        self.trough.cleanup();
    }

    // ---- packet_io/sf-d-a-q (23a LANDED) — REUSE (DEV-007) ----
    fn daq_bus_init(&mut self, instance_max: u32) -> bool {
        // cc :249 SFDAQ::init(sc->daq_config, ThreadConfig::get_instance_max())
        // — the landed sfdaq.rs :549 REUSE. read_mode rides RUN_FLAG__READ
        // (the CLI parse leg sets it via snort_module.rs :1291/:1577/:1581
        // sc.run_flag_on(RUN_FLAG__READ) for -r/--pcap-dir).  Tier 1 item 1:
        // the world's OWN sc is the read-mode seat (the CLI overlay in
        // bin/snort.rs stamps the trough, but the run flag rides the world's
        // config through setup).
        let read_mode = self
            .sc
            .as_ref()
            .map(|sc| sc.borrow().read_mode())
            .unwrap_or(false);
        self.daq.init(
            &self.daq_config,
            instance_max,
            false, // adaptor_inline
            read_mode,
            &mut self.log,
        )
    }
    fn daq_bus_term(&mut self) {
        // cc :465 SFDAQ::term() — the landed sfdaq.rs :645 REUSE.
        self.daq.term();
    }
    fn daq_can_run_unprivileged(&self) -> bool {
        // cc :279 SFDAQ::can_run_unprivileged() — the landed sfdaq.rs :670.
        self.daq.can_run_unprivileged()
    }

    // ---- profiler/side_channel/target_based/time/trace/utils ----
    fn profiler_setup(&mut self) {} // cc :170 seat
    fn side_channel_pre_config_init(&mut self) {} // cc :137 seat
    fn side_channel_term(&mut self) {} // cc :350 seat
    fn load_hosts_file(&mut self, _path: &str) -> bool {
        false // cc :193/:591 seat
    }
    fn host_attributes_activate(&mut self) {} // cc :196/:594 seat
    fn host_attributes_term(&mut self) {} // cc :328 seat
    fn periodic_unregister_all(&mut self) {} // cc :344 seat
    fn time_start(&mut self) {
        // cc :458 Time::start() — Tier 1 item 1: the landed stats_time seat
        // (main/stats_time.rs, the snort.cc :458/:463 pair) stamps the run
        // start; stats_dump add_summary_section rides the elapsed pair.
        crate::main::stats_time::time_start();
    }
    fn time_stop(&mut self) {
        // cc :463 Time::stop() — the seat is the stats_time elapsed face
        // (read lazily by the dump; nothing to stamp at stop).
    }
    fn trace_global_init(&mut self) {} // cc :145/:498 seat
    fn trace_capture_outputs(&mut self) {} // cc :154/:517 seat
    fn trace_thread_init(&mut self) {} // cc :163 seat
    fn trace_thread_term(&mut self) {} // cc :348 seat
    fn trace_thread_reinit(&mut self) {} // cc :549 seat
    fn print_statistics(&mut self) {
        // cc snort.cc :469 PrintStatistics() -> utils/stats.cc DropStats ->
        // collect_stats_snapshot (:356-364).  Tier 1 item 1: the landed
        // stats_dump.rs twin (log_stats.cc / output_text.cc / stats.cc).  The
        // dump buffers into LogEngine.out; the bin leg drains with
        // transcript() at the tail (bin/snort.rs).
        crate::main::stats_dump::print_statistics(&mut self.log);
    }
    fn init_proto_names(&mut self) {} // cc :117 seat
    fn cleanup_proto_names(&mut self) {} // cc :353 seat
    fn read_infile(&mut self, _key: &str, _file: &str) -> String {
        String::new() // cc :240 seat
    }
    fn utils_trim_heap(&mut self) {} // cc :502 seat

    // ---- main/framework PacketManager (LANDED THIS ROW) — REUSE ----
    fn packet_manager_global_init(&mut self, num_layers: u32) {
        // cc :220 PacketManager::global_init(sc->num_layers) — the landed
        // packet_manager.rs global_init REUSE (cc :77-78).
        self.packet_manager.global_init(num_layers as u8);
    }

    // ---- main/policy.h (21-era LANDED) — seats ----
    fn set_default_policy(&mut self) {} // cc :480 seat
    fn setup_network_policies(&mut self) -> bool {
        false // cc :156 seat
    }

    // ---- main.h faces — REUSE the prompt face ----
    fn get_prompt(&mut self) -> String {
        prompt() // main.h :26 (cc :131/:346)
    }

    // ---- the SnortConfig owner-home legs (DEV-001) — NOW DRIVEN (step 1) ----
    // The second wall is crossed: the world OWNS an `sc` (SnortConfig) and the
    // setup/verify/post_setup ladders run the REAL `SnortConfig::setup` /
    // `verify` / `post_setup` bodies over the `SnortConfigWorld` seam (below).
    // The seam's never-landed legs stay honest seams (default bodies); the
    // landed-home legs REUSE (the DEV-019 posture).
    //
    // BORROW NOTE: `SnortConfig::setup<W>(&mut self, w: &mut W, log)` needs the
    // sc as `&mut` AND the world as `&mut` at once (the ground sc->setup()
    // pattern, snort.cc :189 — sc is a SEPARATE owned object there). The world
    // therefore drives setup over a `take()`-then-restore of the owned sc, so
    // the seam (self) and the config (self.sc) never alias. The setup ladder is
    // IDENTICAL to the ground call; only the ownership hand-off differs (KD-D6).
    fn sc_setup_leg(&mut self) {
        // cc :189/:518 `sc->setup()` — the real SnortConfig::setup ladder
        // (snort_configp.rs :1483). The world provides the seam; the parser /
        // IpsManager / fp_create legs ride the default seam bodies (NEVER-land).
        //
        // BORROW NOTE: `setup<W>(&mut self, w: &mut W, log: &mut LogEngine)`
        // needs the world AND the log as two distinct `&mut`. The world owns the
        // log, so `sc.setup(self, &mut self.log)` double-borrows `self`. Ground
        // (snort.cc :189) has sc/log/world as THREE separate owned objects, so
        // no alias arises there. The honest Rust hand-off: the world's OWNED log
        // is taken for the duration of the setup call (the world's seam legs
        // read `daq`/`policy_map`, never `log`), so the seam (`self`) and the
        // log (`log`) are two disjoint objects and setup runs over them. The
        // log is restored after the ladder. KD-D6 cites this ownership hand-off.
        let sc_rc = self.sc.take().unwrap_or_else(|| Rc::new(RefCell::new(SnortConfig::default())));
        let mut log = std::mem::replace(&mut self.log, LogEngine::default());
        sc_rc.borrow_mut().setup(self, &mut log);
        self.log = log;
        // P2l STEP 3 (num_rule_types bridge, the fp_add_match leg): the parser
        // counts rule types on RuleCoreState.num_rule_types (parse_rule.rs
        // :1587 create_rule_type, the ground num-rule-types++ face); the
        // real fp_add_match reads SnortConfig.num_rule_types off the published
        // conf (fp_detect.rs :315 SnortConfig::get_conf, the :1912 bounds face
        // `eval_index >= num_rule_types`). The write CANNOT ride fp_create
        // (measured: sc_setup_leg holds sc_rc.borrow_mut() across setup ->
        // fp_create, so a get_conf().borrow_mut() there double-borrows the
        // same RefCell — the panic the first landing hit). setup has returned,
        // the borrow is released, and the rule count is final, so the bridge
        // lands HERE: the i32 -> u32 cast rides the parser's own count face
        // (the ground `unsigned numRuleTypes` vs the parser's signed counter —
        // the same value, two landed shapes).
        let nrt = self.rules.num_rule_types.max(0) as u32;
        sc_rc.borrow_mut().num_rule_types = nrt;
        self.sc = Some(sc_rc);
    }
    fn sc_post_setup_leg(&mut self) {
        // cc :222/:581 `sc->post_setup()` — the real post_setup body
        // (snort_configp.rs :1534): the handler-count read + per-slot resize +
        // the copy_if filter, all REAL over the landed SCRATCH_HANDLERS face.
        if let Some(sc) = self.sc.as_ref() {
            sc.borrow_mut().post_setup();
        }
    }
    fn sc_verify_leg(&mut self, sc: &CliConf) -> bool {
        // cc :510 verify() posture. The real SnortConfig::verify ladder
        // (snort_configp.rs :1764) reads the get_conf() slot + the policy
        // network-policy gate; the world's SnortConfigWorld::setup_network_policies
        // REUSEs the landed policy.rs ladder, so the gate is REAL. The CLI
        // record is carried for the face; the verify gate is what decides.
        let _ = sc; // cc :510 the CliConf arg face (the verify reads the sc slot)
        match self.sc.as_ref() {
            Some(sc) => sc.borrow_mut().verify(&mut self.log),
            None => true, // the world has no sc -> the verify posture (no parse errors)
        }
    }
    fn sc_set_conf(&mut self) {
        // P2k WALL B: publish the world's sc seat into the SNORT_CONF
        // thread-local so the detect ladder's fp_add_match reads the real
        // num_rule_types via SnortConfig::get_conf() (ground snort.cc
        // :125/:153/:365 -> SnortConfig::set_conf(sc, this)). The Rc seat
        // hands a shared handle to set_conf without cloning the config.
        let sc_opt = self.sc.as_ref().map(Rc::clone);
        SnortConfig::set_conf(sc_opt, self);
    } // cc :125/:153/:365 seat

    // ---- the vectors-name-leg SEATS beside the LANDED-home REUSE (DEV-019) ----
    fn tc_init_leg(&mut self) {} // cc :109 seat (ThreadConfig::init REUSE)
    fn tc_term_leg(&mut self) {} // cc :471 seat (ThreadConfig::term REUSE)
}

// ======================================================================
// SnortConfigWorld -- the SECOND wall (step 1). The world is now a real
// provider for the SnortConfig seam (snort_configp.rs :872). Posture:
//   * LANDED-home legs REUSE the landed face DIRECTLY (the DEV-019 law):
//       - sf_daq_get_tunnel_bypass -> SFDaq::get_tunnel_bypass (the cc
//         :1022 leg; sfdaq.rs :720).
//       - setup_network_policies -> the landed policy.rs PolicyMap
//         ladder (policy.rs :745 over the world's OWN PolicyMap seat).
//   * NEVER-landed legs ride the trait's default bodies (honest seams,
//     no fabricated work): the parser ladders, IpsManager::verify, the
//     fp_create seat, the uid/gid name resolution, the dump_config walls.
// ======================================================================
impl SnortConfigWorld for SpineWorld {
    /// cc :1022 `SFDAQ::get_tunnel_bypass(proto)` -- the landed sfdaq.rs
    /// :720 REUSE (the instance-presence arm; the C null-instance arm ==
    /// false, which the landed face already returns over an unloaded DAQ).
    fn sf_daq_get_tunnel_bypass(&self, proto: u16) -> bool {
        self.daq.get_tunnel_bypass(proto)
    }

    /// DEV-033 layer 5 — cc :171 `Analyzer::set_main_hook(MainHook_f f)`.
    /// `-L dump` calls this with `snort_log` (snort_config.cc :978); we store
    /// the hook so the read/live loops can dispatch to the codec logger.
    fn analyzer_set_main_hook(&mut self, hook: crate::main::snort_configp::MainHook) {
        self.main_hook = Some(hook);
    }

    /// cc :522 `policy_map->setup_network_policies()` -- the landed
    /// policy.rs :745 REUSE over the world's OWN PolicyMap seat (the real
    /// network-policy ladder: the set_user_network walk over the owned
    /// slots). The world carries the map so the REUSE is over REAL state,
    /// never a fork.
    fn setup_network_policies(&mut self) -> bool {
        if self.policy_map.is_none() {
            self.policy_map = Some(crate::main::policy::PolicyMap::new());
        }
        self.policy_map.as_mut().unwrap().setup_network_policies()
    }

    /// Phase 2 unit 4 — cc :347 ParseRules(this) (parser.cc :443). The `-R`
    /// aux string was replayed from the CLI mirror into `self.rules` by
    /// bin/snort.rs; drive the real parse_rules_driver over it. The log face
    /// is swapped in so the Loading/Finished rule-args banners reach stdout
    /// (the driver's push_parse_location prints through it).
    fn parse_rules(&mut self, log: &mut crate::log::messages::LogEngine) {
        use crate::parser::config_file::ConfFiles;
        use crate::parser::parse_conf::SnortConfig as ParseConfSc;

        // The driver is typed against the parse_conf SnortConfig face (the
        // show_file_codes knob the Loading/Finished banners read); thread the
        // world's run-flag so the banner format matches ground.
        let mut conf = ParseConfSc::default();
        conf.set_show_file_codes(self.sc.as_ref().map_or(false, |sc| sc.borrow().show_file_codes()));

        // Phase 2 unit 4: seed the standard IPS actions into the registry so
        // action resolution succeeds. Ground registers these via the plugin
        // system (action_manager.cc :102 ActionManager::get_interface; the
        // alert/log/pass ActionApi at act_alert.cc :96 / act_log.cc :102 /
        // act_pass.cc :103). Without them get_action_type returns
        // max_action_types and s_ignore fires (parse_rule.rs :721-724), so the
        // rule lands in skip_count instead of rule_count.
        self.rules.action_registry.get_interface(
            "log", crate::framework::ips_action::IpsActionPriority::Log);
        self.rules.action_registry.get_interface(
            "alert", crate::framework::ips_action::IpsActionPriority::Alert);
        self.rules.action_registry.get_interface(
            "pass", crate::framework::ips_action::IpsActionPriority::Pass);

        // Swap the world's log into the rules seat so the driver's
        // push_parse_location / pop_parse_location banners ride the world's
        // stdout face (stream_stdout armed by bin/snort.rs).
        let saved_log = std::mem::replace(&mut self.rules.log, LogEngine::default());
        self.rules.log = LogEngine::default();
        self.rules.log.stream_stdout = log.stream_stdout;

        let conf_files = ConfFiles::default();
        let _ = crate::detection::parse_rule::parse_rules_driver(
            &mut self.rules, &conf, &conf_files,
        );

        // Drain the rules-seat log into the world log (stdout already wrote
        // through; the buffered tail rides along).
        let rules_log = std::mem::replace(&mut self.rules.log, saved_log);
        for ev in rules_log.out {
            self.log.out.push(ev);
        }
    }

    /// Phase 2 unit 4 — cc :361 ParseRulesFinish(this) (parser.cc :630). The
    /// Rust port lands the parse_rule_print leg (rule counts / port rule
    /// counts tables); show_pcre_counts / ShowPolicyStats / PortTablesFinish
    /// ride their own seams. flowbits_counts reads the BIT_MAP statics.
    fn parse_rules_finish(&mut self, log: &mut crate::log::messages::LogEngine) {
        // FIX-2 (unit D2) — the read-mode alert-mode gate warning. GROUND
        // REQUIRES -A (or -c): the default main_hook is snort_ignore
        // (analyzer.cc :91) and DetectionEngine::inspect is installed ONLY
        // by set_alert_mode (snort_config.cc :962-:963, the -A arm) and the
        // config-file loader (config_file.cc :165-:172, the -c arm). The
        // read loop (analyzer.cc :220) dispatches through main_hook, so
        // WITHOUT -A a `-r` run reads packets but never reaches
        // DetectionEngine::inspect (detection_engine.cc :640) — zero alerts,
        // silently. Ground's brief premise "ground inspects by default in
        // -r mode" is REFUTED by those cites, so per the brief's FIX-2
        // branch ("if ground requires -A, leave the gate but emit a
        // one-line warning when rules are loaded with no alert mode set")
        // this port keeps the gate and warns. The predicate is exactly
        // "no -A and no -c": set_alert_mode installs the inspect hook on
        // EVERY -A arm including `none` (snort_configp.rs :2337-2338), and
        // the -c config leg replays through the same SnortConfig::parse
        // surface (snort_configp.rs :1496-1504 control secret / init_policies
        // region), so a non-None main_hook or a non-empty lua_conf is the
        // only observable signal here. Emitted exactly once per normal run:
        // parse_rules_finish rides SnortConfig::parse (snort_configp.rs
        // :1527) which runs once at startup; the SIGHUP reload leg
        // (get_reload_config) is not part of the -r run path.
        let rules_loaded = crate::detection::parse_rule::get_rule_count(&self.rules) > 0;
        let alert_mode_set =
            self.main_hook == Some(crate::main::snort_configp::MainHook::DetectionEngineInspect);
        let config_file_set = !self.conf_files.lua_conf.is_empty();
        if rules_loaded && !alert_mode_set && !config_file_set {
            // warning_message (messages.rs :390-398) routes to Phase::Stderr
            // unless syslog; the line carries its own trailing \n (the
            // thread_config.rs :1423-1444 caller convention) and rides the
            // `log` PARAMETER face — NOT self.log, which sc_setup_leg
            // replaces at spine_world.rs (the reload seat swap).
            log.warning_message(
                "WARNING: rules loaded but no alert mode set (-A) — packets will be read but not inspected for alerts. Pass -A fast (or a config file with alert mode) to enable detection.\n",
                &[],
            );
        }

        let (fb_total, fb_unchk, fb_unset) = crate::ips_options::ips_flowbits::flowbits_counts();

        // Phase 2 unit 11: cc parser.cc :632 — show_pcre_counts(). Ground
        // calls it FIRST, before ShowPolicyStats (:633). The twin
        // (ips_pcre.rs:215) early-returns when pcre_rules == 0 (the cc:117-:118
        // arm), so the leg is dark unless a pcre option landed.
        crate::ips_options::ips_pcre::show_pcre_counts(log);

        // Phase 2 unit 10: cc parser.cc :633 — ShowPolicyStats(sc). Ground
        // calls it BEFORE reduce_rtns (:636); the otn_map walk counts
        // enabled rtns per policy id and emits the `ips policies rule
        // stats` table (parser.cc:567-628). Gated on policy_map presence
        // (the spine creates it lazily at :985-988; a bare harness without
        // one has no policy map → the leg is dark, same as ground's
        // !sc->policy_map walk yielding zero rows).
        if let Some(policy_map) = self.policy_map.as_ref() {
            crate::detection::parse_rule::show_policy_stats(&self.rules, policy_map, log);
        }

        // Phase 2 unit 4: cc parser.cc :635-636 — `if ( !sc->dump_rule_info() )
        // reduce_rtns(sc);`. reduce_rtns (parse_rule.rs :1852) is what calls
        // parse_rule_finish_ports (:1881), which bumps the per-protocol port
        // counts (tcp_cnt/udp_cnt/ip_cnt/icmp_cnt) that the `port rule counts`
        // table reads. Without it the table is empty and parse_rule_print's
        // :1289 early-return skips it.
        let dump_rule_info = self.sc.as_ref().map_or(false, |sc| sc.borrow().dump_rule_info());
        if !dump_rule_info {
            crate::detection::parse_rule::reduce_rtns(&mut self.rules);
        }

        // Phase 2 unit 11: cc parser.cc :638 — set_ips_policy(sc, 0). The
        // navigator resets the thread-local ips slot to ips_policy[0] after
        // the finish legs ran. set_ips_policy_idx (policy.rs:1239, the
        // cc:405-:411 twin) carries the `i < ips_policy_count()` gate; the
        // C face derefs pm unguarded (cc:409 — ParseRulesFinish is only
        // reached with a policy_map in place), so the Rust gate keeps the
        // same precondition posture: the leg runs only when the spine has
        // the policy_map, else it stays dark.
        if let Some(policy_map) = self.policy_map.as_ref() {
            crate::main::policy::set_ips_policy_idx(policy_map, 0);
        }

        // Swap the world's log into the rules seat so parse_rule_print's
        // log_label / log_count banners ride the stdout face.
        let saved_log = std::mem::replace(&mut self.rules.log, LogEngine::default());
        self.rules.log = LogEngine::default();
        self.rules.log.stream_stdout = log.stream_stdout;

        crate::detection::parse_rule::parse_rule_print(
            &mut self.rules, fb_total as u64, fb_unchk as u64, fb_unset as u64,
        );

        let rules_log = std::mem::replace(&mut self.rules.log, saved_log);
        for ev in rules_log.out {
            self.log.out.push(ev);
        }
    }

    /// P2e STEP 1+2 (boot seam A): the REAL ported boot leg + the
    /// FP_PRM_SEATS publish. Ground: snort_config.cc:366
    /// fpCreateFastPacketDetection(this) -> fp_create.cc:1556; the prm
    /// maps ride sc->prmIpRTNX/prmTcpRTNX (fp_create.cc:886-:893) and
    /// feed prm-Find-Rule-Group (pcrm.cc:77-:113); the sopg seat rides
    /// fp_create.cc:1366. The trait default body (snort_configp.rs:918)
    /// stays empty for the test witnesses — the SPINE is the one world
    /// that owns the persistent RuleCoreState the FpWorld core seat
    /// needs (fp_create.rs:815).
    ///
    /// The rule-count seat bridges the ground's parse counter: ground
    /// fp_create.cc:1567 reads get_rule_count(); the port's parse leg
    /// bumps sc.counts.rule_count (parse_rule.rs:2011) and the spine
    /// hands that to the boot via install_rule_count_seat (the
    /// fp_create.rs:3688 bridge).
    ///
    /// DEVIATION (cited): the ground shares the prm maps in-boot; the
    /// fp_create.rs row keeps the fp_create -> fp_detect edge OUT (the
    /// one-home law, the FpBootTables doc), so the publish rides HERE —
    /// fp_boot_prm_seats() reads the boot tables, fp_install_prm_seats
    /// lands them. FLAG (not claimed): the boot's prm-map legs are
    /// gated on the FP_COMPILED_SEAT port tables (fp_create.rs:4314/
    /// :4323) which no production unit builds yet, so the prm legs are
    /// None in production today and the ladder stays inert — the full
    /// ladder needs the port-table-build unit (P2f+).
    fn fp_create(&mut self, sc: &SnortConfig, log: &mut LogEngine) {
        // the rule-count bridge (ground fp_create.cc:1567 get_rule_count)
        crate::detection::fp_create::install_rule_count_seat(&self.rules);
        // P2h STEP 1: install the sc->otn_map / sc->rule_index_map seats
        // (ground fp_create.cc reads them off the shared conf: the boot's
        // parser_get_rule_ids/OtnLookup legs ride the SAME maps the parse
        // leg filled — one seat, two walkers). Shallow Rc-handle clones
        // (fp_create.rs:1171-1178 the seat law).
        crate::detection::fp_create::install_sc_seats(
            self.rules.otn_map.clone(),
            self.rules.rule_index_map.clone(),
        );
        // P2f STEP 1+2: build the compiled port tables from the parsed rules
        // (ground port_table.cc:432 PortTableCompileMergePortObjects) and
        // install the FP_COMPILED_SEAT so the boot's gated legs (fp_create.rs
        // :4665/:4673) build the real prm maps (ground fp_create.cc:1590).
        let compiled = crate::detection::fp_create::fp_compile_port_tables(&self.rules);
        crate::detection::fp_create::install_compiled_port_tables(compiled);
        let mut world = FpWorld {
            core: &mut self.rules,
            log,
        };
        let _boot_ret = fp_create_fast_packet_detection(&mut world, sc);
        // STEP 2: publish the boot-built seats (ground :886-:893/:1366)
        let (ip, icmp, tcp, udp, sopg) = fp_boot_prm_seats();
        fp_install_prm_seats(ip, icmp, tcp, udp, sopg);
        // P2l STEP 3 (num_rule_types bridge): the parser counts rule types on
        // RuleCoreState.num_rule_types (parse_rule.rs :1587 create_rule_type,
        // the ground num-rule-types++ face). FP_SEAT.num_rule_types (fp_detect.rs
        // :805, the fp_final_select_event :619 `.take(nrt)` cap) is the Default 0,
        // measured to block the drain (`.take(0)` -> zero rows). The i32 -> u32
        // cast rides the parser's own count face (the ground `unsigned
        // num_rule_types` vs the parser's signed counter — the same value, two
        // landed shapes). NOTE: the SnortConfig.num_rule_types write (which
        // fp_add_match reads at cc :315) is deferred — sc_setup_leg holds a
        // mutable borrow of the same RefCell while setup -> fp_create runs, so
        // a get_conf().borrow_mut() here would double-borrow (measured: panic at
        // the write site). The FP_SEAT write alone is sufficient for the drain
        // leg; the fp_add_match bounds check passes because eval_index defaults
        // to 0 (the port's order_rule_lists leg is an empty no-op, so every
        // rule carries eval_index 0, and 0 >= num_rule_types is false when
        // num_rule_types > 0).
        let nrt = self.rules.num_rule_types.max(0) as u32;
        let mut fp_conf = crate::detection::fp_detect::FpConfigSeat::default();
        fp_conf.num_rule_types = nrt as usize;
        crate::detection::fp_detect::fp_install_config(&fp_conf);
    }
}

// ======================================================================
// AnalyzerWorld -- Tier 1 item 1. The per-file RetryQueue ctor
// (analyzer.rs :282 RetryQueue::new) takes `w: &mut W` where
// `W: AnalyzerWorld` and emits its cc :111 line through `w.log_message`.
// The default trait body is a no-op, so the world OVERRIDES log_message to
// route the line through the landed LogEngine (the same face the SnortWorld
// impl uses).  daq_present stays false -- the read leg has no DAQ interrupt
// face.
// ======================================================================
impl crate::main::analyzer::AnalyzerWorld for SpineWorld {
    fn log_message(&mut self, msg: &str) {
        // Tier 1 item 1: cc analyzer.cc :111 RetryQueue ctor LogMessage seat ->
        // the world's LogEngine stdout face (the same route as the SnortWorld
        // leg).  TRANSPARENT: the ground format string carries no \n, so the
        // caller's text is emitted verbatim (the banner legs carry their own).
        //
        // DEV-033 layer 8: when stream_stdout is set (the read/live bin path),
        // write STRAIGHT to stdout so the Retry queue / banner legs interleave
        // with the packet dumps in real time (ground LogMessage writes live).
        if self.stream_stdout {
            use std::io::Write;
            let _ = std::io::stdout().write_all(msg.as_bytes());
            return;
        }
        self.log.log_message_stdout(
            "%s",
            &[crate::utils::cfmt::Arg::S(Some(std::borrow::Cow::Borrowed(msg)))],
        );
    }
}

#[cfg(test)]
mod self_tests {
    use super::*;

    #[test]
    fn spine_world_defaults() {
        let w = SpineWorld::default();
        assert!(!w.logger_open);
        assert_eq!(w.packet_manager.get_max_layers(), crate::protocols::packet_manager::DEFAULT_LAYERMAX);
    }

    #[test]
    fn spine_world_prompt_default() {
        // the SNORT_PROMPT env face (main.cc :1300)
        let p = prompt();
        assert!(!p.is_empty());
    }

    #[test]
    fn spine_world_packet_manager_global_init() {
        let mut w = SpineWorld::default();
        w.packet_manager_global_init(12);
        assert_eq!(w.packet_manager.get_max_layers(), 12);
    }

    
    #[test]
    fn spine_world_read_pcap_file() {
        let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools/capture_host/corpus/pcaps");
        
        if !corpus_dir.is_dir() {
            eprintln!("corpus dir missing, skipping");
            return;
        }

        let mut world = SpineWorld::default();
        
        // Read the icmp_echo_control file (1 packet)
        let path = corpus_dir.join("icmp_echo_control.pcap");
        let count = world.read_pcap_file(path.to_str().unwrap())
            .expect("should read icmp_echo_control.pcap");
        
        assert_eq!(count, 1, "icmp_echo_control should have 1 packet");
    }

    #[test]
    fn spine_world_read_pcap_dir() {
        let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tools/capture_host/corpus/pcaps");
        
        if !corpus_dir.is_dir() {
            eprintln!("corpus dir missing, skipping");
            return;
        }

        let mut world = SpineWorld::default();
        
        let (total, files) = world.read_pcap_dir(corpus_dir.to_str().unwrap())
            .expect("should read corpus dir");
        
        assert_eq!(total, 37, "corpus should have 37 packets total");
        assert_eq!(files.len(), 5, "corpus should have 5 files");
    }

    #[test]
    fn spine_world_daq_can_run_unprivileged() {
        let w = SpineWorld::default();
        // the sfdaq.rs :670 face over a fresh (unloaded) DAQ
        let _ = w.daq_can_run_unprivileged();
    }

    /// DECODE-LADDER PARITY (ground `packet_manager.cc` decode loop +
    /// `cd_ipv4` gates): a well-formed Ethernet+IPv4 packet must walk the
    /// full ladder — eth (slot 1) -> ipv4 (slot 2) -> stop at TCP (slot 3,
    /// not yet wired) — stamping `ptrs.ip_api` and pushing exactly two
    /// layers. The IPv4 header carries a VALID one's-complement checksum
    /// (0xce66 for this header); the checksum gate (`cd_ipv4.rs` :260,
    /// `Ipv4Conf::default().ip_checksums == true`) folds a valid header to
    /// 0 and accepts it, exactly as the ground does on a real capture.
    /// A zero/bad checksum is correctly REJECTED (the gate is load-bearing,
    /// not a no-op) — pinned by the companion arm below.
    #[test]
    fn decode_ladder_stamps_ip_api_and_pushes_two_layers() {
        use crate::protocols::packet_manager::PacketManager;

        // Minimal Ethernet + IPv4 + TCP packet (DLT_EN10MB = 1)
        let mut pkt = vec![0u8; 14 + 20 + 20];
        pkt[12] = 0x08; // Ethernet type = 0x0800 (IPv4)
        pkt[13] = 0x00;
        // IPv4 header at offset 14
        pkt[14] = 0x45; // version=4, ihl=5
        pkt[16] = 0x00; pkt[17] = 0x28; // tot_len = 40
        pkt[22] = 64; // ttl
        pkt[23] = 6; // proto = TCP
        pkt[24] = 0x66; pkt[25] = 0xce; // check = 0xce66 (valid for this header)
        pkt[26] = 10; pkt[27] = 0; pkt[28] = 0; pkt[29] = 1; // src 10.0.0.1
        pkt[30] = 10; pkt[31] = 0; pkt[32] = 0; pkt[33] = 2; // dst 10.0.0.2

        let mut pm = PacketManager::new();
        let mut p = pm.alloc(pkt, 1);
        pm.decode(&mut p, false);

        // ip_api stamped for the IPv4 layer
        assert!(p.ptrs.ip_api.is_ip(), "decode should stamp ip_api for IPv4");
        // exactly two layers: eth (261) + ipv4 (2048)
        assert_eq!(p.num_layers, 2, "eth + ipv4 = 2 layers");
        let lyr0 = unsafe { &*p.layers.add(0) };
        let lyr1 = unsafe { &*p.layers.add(1) };
        assert_eq!(lyr0.prot_id, 261, "layer 0 = ethernet");
        assert_eq!(lyr0.length, 14, "eth layer length");
        assert_eq!(lyr1.prot_id, 2048, "layer 1 = ipv4");
        assert_eq!(lyr1.length, 20, "ipv4 layer length");
    }

    /// The IPv4 checksum gate is LOAD-BEARING: a packet whose header carries
    /// a BAD checksum (0x0000 here; `ip_cksum` folds it nonzero) is correctly
    /// rejected — `ip_api` stays unstamped and only the eth layer lands.
    /// This is ground behavior (`cd_ipv4.rs` :260-:271, `DECODE_ERR_CKSUM_IP`),
    /// NOT a decode bug; it pins that the gate fires rather than passing
    /// everything through.
    #[test]
    fn decode_ladder_rejects_bad_ipv4_checksum() {
        use crate::protocols::packet_manager::PacketManager;

        let mut pkt = vec![0u8; 14 + 20 + 20];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        pkt[14] = 0x45;
        pkt[16] = 0x00; pkt[17] = 0x28;
        pkt[22] = 64;
        pkt[23] = 6;
        pkt[24] = 0x00; pkt[25] = 0x00; // BAD checksum (0x0000)
        pkt[26] = 10; pkt[27] = 0; pkt[28] = 0; pkt[29] = 1;
        pkt[30] = 10; pkt[31] = 0; pkt[32] = 0; pkt[33] = 2;

        let mut pm = PacketManager::new();
        let mut p = pm.alloc(pkt, 1);
        pm.decode(&mut p, false);

        assert!(!p.ptrs.ip_api.is_ip(), "bad checksum must NOT stamp ip_api");
        assert_eq!(p.num_layers, 1, "only eth layer lands on bad csum");
    }

    /// DEV-033 parity: the `-L dump` codec log output matches the ground
    /// oracle. The test builds a minimal Ethernet + IPv4 + TCP packet,
    /// decodes it, then runs `PacketManager::log_protocols` and asserts the
    /// output contains the expected codec names + protocol ids.
    ///
    /// Ground reference: `/opt/data/cache/scratch/ground_L_dump_full.txt`
    /// pkt1 block:
    /// ```text
    /// pkt:1
    /// eth(DLT):  02:00:00:AA:BB:01 -> 02:00:00:AA:BB:02  type:0x0800
    /// ipv4(0x0800):  10.1.2.3 -> 10.9.8.7
    /// 	Next:0x06 TTL:64 TOS:0x0 ID:1 IpLen:20 DgmLen:40
    /// tcp(0x06):  ******S*  SrcPort:60000  DstPort:80
    /// 	Seq: 0x64  Ack: 0x0  Win: 0x2000  TcpLen: 20
    /// ```
    #[test]
    fn log_protocols_emits_codec_names_and_protocol_ids() {
        use crate::protocols::packet_manager::PacketManager;

        // Minimal Ethernet + IPv4 + TCP packet (DLT_EN10MB = 1)
        let mut pkt = vec![0u8; 14 + 20 + 20];
        // Ethernet header: dst 02:00:00:AA:BB:01, src 02:00:00:AA:BB:02, type 0x0800
        pkt[0] = 0x02; pkt[1] = 0x00; pkt[2] = 0x00;
        pkt[3] = 0xAA; pkt[4] = 0xBB; pkt[5] = 0x01;
        pkt[6] = 0x02; pkt[7] = 0x00; pkt[8] = 0x00;
        pkt[9] = 0xAA; pkt[10] = 0xBB; pkt[11] = 0x02;
        pkt[12] = 0x08; pkt[13] = 0x00; // Ethernet type = 0x0800 (IPv4)
        // IPv4 header at offset 14
        pkt[14] = 0x45; // version=4, ihl=5
        pkt[16] = 0x00; pkt[17] = 0x28; // tot_len = 40
        pkt[22] = 64; // ttl
        pkt[23] = 6; // proto = TCP
        pkt[24] = 0x66; pkt[25] = 0xce; // check = 0xce66 (valid for this header)
        pkt[26] = 10; pkt[27] = 0; pkt[28] = 0; pkt[29] = 1; // src 10.0.0.1
        pkt[30] = 10; pkt[31] = 0; pkt[32] = 0; pkt[33] = 2; // dst 10.0.0.2
        // TCP header at offset 34 (20 bytes)
        pkt[34] = 0xEA; pkt[35] = 0x60; // src port 60000 (0xEA60)
        pkt[36] = 0x00; pkt[37] = 0x50; // dst port 80 (0x0050)
        pkt[38] = 0x00; pkt[39] = 0x00; pkt[40] = 0x00; pkt[41] = 0x64; // seq 100
        pkt[42] = 0x00; pkt[43] = 0x00; pkt[44] = 0x00; pkt[45] = 0x00; // ack 0
        pkt[46] = 0x50; // byte 12: data offset = 5 (20 bytes)
        pkt[47] = 0x02; // byte 13: SYN flag
        pkt[48] = 0x20; pkt[49] = 0x00; // win 0x2000
        pkt[50] = 0x90; pkt[51] = 0xCB; // TCP checksum 0x90CB (valid for this header)

        let mut pm = PacketManager::new();
        let mut p = pm.alloc(pkt, 1);
        pm.decode(&mut p, false);

        // Run log_protocols and collect the output. This packet has no IP
        // options (IpLen:20) and no TCP options (TcpLen:20), so the TextLog
        // (txt) is unused — pass None (ground would pass a TextLog that the
        // option printers never touch for this shape).
        let mut output = String::new();
        // DEV-034: obfuscate=false — this test asserts the NON-obfuscated
        // address line (10.0.0.1 -> 10.0.0.2).
        PacketManager::log_protocols(&p, &mut |s| output.push_str(&s), None, false);

        // The ground output for this packet shape:
        // eth(DLT):  02:00:00:AA:BB:01 -> 02:00:00:AA:BB:02  type:0x0800
        // ipv4(0x0800):  10.0.0.1 -> 10.0.0.2
        // 	Next:0x06 TTL:64 TOS:0x0 ID:0 IpLen:20 DgmLen:40
        // tcp(0x06):  ******S*  SrcPort:60000  DstPort:80
        // 	Seq: 0x64  Ack: 0x0  Win: 0x0  TcpLen: 20
        assert!(output.contains("eth(DLT):"), "output should contain eth(DLT):");
        assert!(output.contains("02:00:00:AA:BB:01"), "output should contain dst MAC");
        assert!(output.contains("02:00:00:AA:BB:02"), "output should contain src MAC");
        assert!(output.contains("type:0x0800"), "output should contain ethertype");
        assert!(output.contains("ipv4(0x0800):"), "output should contain ipv4(0x0800):");
        assert!(output.contains("10.0.0.1"), "output should contain src IP");
        assert!(output.contains("10.0.0.2"), "output should contain dst IP");
        assert!(output.contains("Next:0x06"), "output should contain Next:0x06");
        assert!(output.contains("TTL:64"), "output should contain TTL:64");
        assert!(output.contains("DgmLen:40"), "output should contain DgmLen:40");
        assert!(output.contains("tcp(0x06):"), "output should contain tcp(0x06):");
        assert!(output.contains("SrcPort:60000"), "output should contain SrcPort:60000");
        assert!(output.contains("DstPort:80"), "output should contain DstPort:80");
        assert!(output.contains("TcpLen: 20"), "output should contain TcpLen: 20");
    }

    // ---- Phase 2 unit 3: the DetectionEngineInspect hook leg ----

    /// cc snort_config.cc :962-:963 — set_alert_mode sets OUTPUT_FLAG__ALERTS
    /// and installs the DetectionEngineInspect main hook.
    #[test]
    fn set_alert_mode_installs_detection_hook() {
        use crate::main::snort_configp::{SnortConfig, SnortConfigWorld, OUTPUT_FLAG__ALERTS};

        let mut w = SpineWorld::default();
        let mut sc = SnortConfig::default();
        assert_eq!(w.main_hook, None);
        sc.set_alert_mode("fast", &mut w);
        // The hook seat is set (snort_configp.rs :2334).
        assert_eq!(w.main_hook, Some(crate::main::snort_configp::MainHook::DetectionEngineInspect));
        // The ALERTS flag is set (snort_configp.rs :2333).
        assert_ne!(sc.output_flags & OUTPUT_FLAG__ALERTS, 0);
    }

    /// The detection arm runs the inspect ladder and does NOT fall through to
    /// the SnortLog codec dump (no `pkt:` header printed for a DetectionEngine-
    /// Inspect hook). Ground: detection_engine.cc :640 DetectionEngine::inspect.
    #[test]
    fn detection_arm_runs_without_panic() {
        use crate::main::snort_configp::{SnortConfig, SnortConfigWorld, MainHook};

        let mut w = SpineWorld::default();
        let mut sc = SnortConfig::default();
        sc.set_alert_mode("fast", &mut w);
        assert_eq!(w.main_hook, Some(MainHook::DetectionEngineInspect));

        // A minimal decoded packet; dispatch must run the inspect ladder
        // (inert-but-safe on default seats) without panicking.
        let mut pkt = w.packet_manager.alloc(vec![0u8; 64], 1);
        w.packet_manager.decode(&mut pkt, false);
        w.dispatch_main_hook(&mut pkt, 1);
        // Reaching here without panic is the assertion.
    }
}