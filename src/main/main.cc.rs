#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// main.cc — ported from ground main.cc (1315 L, md5 48b9e248938bb9ab9510c05a57d5464a, 35,886 B)
// This is the Snort3 main entry point and process orchestration layer.
//
// DEVIATIONS FROM GROUND (documented):
//   - C++ Pig class uses std::thread; Rust port uses thread::JoinHandle with a simplified
//     execution model (ground spawns analyzer threads; Rust port is structural only).
//   - C++ uses raw pointers for Analyzer, Swapper, thread; Rust uses Option<AnalyzerCore>.
//   - Global state (exit_requested, paused, pigs_started, etc.) uses AtomicBool/AtomicU32
//     instead of C++ globals.
//   - C++ Signal handling (sigaction, pig_signal_t) not fully ported — structural only.
//   - C++ Lua command callbacks (main_quit, main_help, etc.) not ported — requires Lua bindings.
//   - C++ ControlMgmt (shell mode) not ported — requires SHELL compile-time feature.
//   - C++ Periodic::check() WIRED — calls periodic::check() from house_keeping().
//   - C++ PluginManager::empty_trash(), InspectorManager::empty_trash() WIRED —
//     calls the stub implementations from house_keeping().
//   - C++ ThreadConfig WIRED — get_instance_max() and start_watchdog() called from snort_main().
//   - C++ Analyzer::run() is a blocking call; Rust port is structural (no blocking loop).
//   - C++ SFDAQInstance lifecycle managed by Pig::prep/start/stop; Rust port simplifies
//     to show the structure without full DAQ wiring.
//   - C++ Analyzer::execute(AnalyzerCommand*) vs Rust AnalyzerCore::execute(u64): the Rust
//     port uses u64 command IDs, but there is NO command registry yet (the "AC wall" has
//     not landed). Commands are structural placeholders.
//   - C++ ProcessState is a singleton; Rust ProcessState is created per-use (no global).

use crate::main::analyzer::{AnalyzerCore, STATE_NEW, STATE_INITIALIZED, STATE_STARTED, STATE_STOPPED, STATE_FAILED};
use crate::main::snort_::Snort;
use crate::main::snort_configp::SnortConfig;

use crate::main::thread_config::ThreadConfig;
use crate::helpers::ring::Ring;
use crate::time::periodic;
use crate::managers::plugin_manager::PluginManager;
use crate::managers::inspector_manager::InspectorManager;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::thread;

// ============================================================================
// Global state (main.cc :60-:135)
// ============================================================================

static EXIT_REQUESTED_GLOBAL: AtomicBool = AtomicBool::new(false);
static MAIN_EXIT_CODE: AtomicU32 = AtomicU32::new(0);
static PAUSED: AtomicBool = AtomicBool::new(false);
static PTHREADS_STARTED: AtomicBool = AtomicBool::new(false);
static PTHREADS_RUNNING: AtomicBool = AtomicBool::new(false);

const MAIN_SLEEP_NS: u64 = 1_000_000; // 0.001 sec (main.cc :95)
const DEF_PROF_SAMPLE: u64 = 19; // main.cc :97

/// Prompt string (main.cc :96, overridden by SNORT_PROMPT env var)
fn get_prompt() -> String {
    std::env::var("SNORT_PROMPT").unwrap_or_else(|_| "o\")~ ".to_string())
}

// ============================================================================
// Pig class (main.cc :137-:268) — manages one analyzer instance
// ============================================================================

pub struct Pig {
    pub analyzer: Option<AnalyzerCore>,
    pub awaiting_privilege_change: bool,
    pub requires_privileged_start: bool,
    // Note: Swapper has raw pointers (*mut c_void) which are not Send.
    // In the full port, this would be managed outside the Pig struct or use unsafe Send wrapper.
    // For this structural port, we omit it.
    athread: Option<thread::JoinHandle<()>>,
    idx: u32,
}

impl Pig {
    pub fn new() -> Self {
        Pig {
            analyzer: None,
            awaiting_privilege_change: false,
            requires_privileged_start: true,
            athread: None,
            idx: u32::MAX, // (unsigned)-1
        }
    }

    pub fn set_index(&mut self, index: u32) {
        self.idx = index;
    }

    /// Prep the pig: create SFDAQInstance, init DAQ, create Analyzer
    /// (main.cc :172-:210)
    pub fn prep(&mut self, source: &str) -> bool {
        // Note: In the full port, this would:
        // 1. Get SnortConfig::get_conf()
        // 2. Create SFDAQInstance(source, idx, sc->daq_config)
        // 3. Call SFDAQ::init_instance(instance, sc->bpf_filter)
        // 4. Create Analyzer(instance, idx, source, sc->pkt_cnt, sc->retry_timeout)
        // 5. Set analyzer->set_skip_cnt(sc->pkt_skip)
        // For this structural port, we log the intent.
        println!("Pig[{}]: prep('{}') — requires SFDAQInstance + Analyzer wiring", self.idx, source);
        true
    }

    /// Start the pig: create Swapper, spawn analyzer thread
    /// (main.cc :212-:230)
    pub fn start(&mut self) {
        // Note: In the full port, this would:
        // 1. Assert !athread
        // 2. LogMessage("++ [%u] %s\n", idx, analyzer->get_source())
        // 3. Create Swapper(SnortConfig::get_main_conf())
        // 4. Spawn std::thread(ref(*analyzer), swapper, ++run_num)
        // For this structural port, we log the intent.
        if let Some(ref _analyzer) = self.analyzer {
            println!("Pig[{}]: start() — spawning analyzer thread", self.idx);
        }
    }

    /// Stop the pig: delete swapper, join thread, delete analyzer
    /// (main.cc :232-:250)
    pub fn stop(&mut self) {
        // Note: In the full port, this would:
        // 1. Delete swapper
        // 2. athread->join()
        // 3. Delete athread
        // 4. LogMessage("-- [%u] %s\n", idx, analyzer->get_source())
        // 5. Delete analyzer
        // For this structural port, we log the intent.
        println!("Pig[{}]: stop() — joining analyzer thread", self.idx);
    }

    /// Queue a command for the analyzer
    /// (main.cc :252-:265)
    /// Note: The ground code calls analyzer->execute(ac) where ac is AnalyzerCommand*.
    /// The Rust AnalyzerCore::execute takes u64 (command ID), but there is NO command
    /// registry yet (the "AC wall" has not landed). This method is structural only.
    pub fn queue_command(&mut self, _ac_id: u64, _orphan: bool) -> bool {
        // Note: In the full port, this would:
        // 1. Check analyzer && athread
        // 2. ac->get() (refcount)
        // 3. analyzer->execute(ac)
        // For this structural port, we log the intent.
        println!("Pig[{}]: queue_command({}) — requires Analyzer::execute wiring", self.idx, _ac_id);
        false
    }

    /// Reap completed commands
    /// (main.cc :267)
    pub fn reap_commands(&mut self) {
        // Note: In the full port, this would call analyzer->reap_commands()
        println!("Pig[{}]: reap_commands() — requires Analyzer::reap_commands wiring", self.idx);
    }
}

// ============================================================================
// Pig globals (main.cc :252-:268)
// ============================================================================

static MAX_PIGS: AtomicU32 = AtomicU32::new(0);
static PIGS_STARTED: Mutex<Option<Vec<bool>>> = Mutex::new(None);
static PIGS_RUNNING: Mutex<Option<Vec<bool>>> = Mutex::new(None);
static PIGS: Mutex<Option<Vec<Pig>>> = Mutex::new(None);
static PIGS_FAILED: AtomicU32 = AtomicU32::new(0);

/// Get a lazy pig slot (main.cc :260-:268)
fn get_lazy_pig(max: u32) -> Option<usize> {
    let mut pigs_guard = PIGS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut pigs) = *pigs_guard {
        for (i, pig) in pigs.iter().enumerate().take(max as usize) {
            if pig.analyzer.is_none() {
                return Some(i);
            }
        }
    }
    None
}

// ============================================================================
// main_poke / main_read (main.cc :101-:135) — Ring-based command queue
// ============================================================================

static PIG_POKE: Mutex<Option<Ring<u32>>> = Mutex::new(None);

fn main_poke(id: u32) {
    let mut ring_guard = PIG_POKE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut ring) = *ring_guard {
        ring.put(id);
    }
}

fn main_read() -> i32 {
    let mut ring_guard = PIG_POKE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut ring) = *ring_guard {
        ring.get(0xFFFFFFFF) as i32 // Ring::get(-1) returns -1 when empty
    } else {
        -1
    }
}

// ============================================================================
// Housekeeping (main.cc :880-:970)
// ============================================================================

fn signal_check() -> bool {
    // Note: In the full port, this would:
    // 1. Get ProcessState instance
    // 2. Call process_state.get_pending_signal()
    // 3. Switch on signal type and call appropriate handler
    // For this structural port, we log the intent.
    println!("signal_check() — requires ProcessState + signal handlers");
    false
}

fn reap_commands() {
    let max_pigs = MAX_PIGS.load(Ordering::Relaxed);
    let mut pigs_guard = PIGS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut pigs) = *pigs_guard {
        for pig in pigs.iter_mut().take(max_pigs as usize) {
            pig.reap_commands();
        }
    }
    // Note: orphan_commands cleanup not ported (requires AnalyzerCommand lifecycle)
}

fn house_keeping(check_signals: bool) -> bool {
    if check_signals && PTHREADS_STARTED.load(Ordering::Relaxed) {
        signal_check();
    }

    reap_commands();

    // Periodic callbacks (main.cc :918)
    periodic::check();

    // Plugin/Inspector manager trash cleanup (main.cc :920-:921)
    PluginManager::empty_trash();
    InspectorManager::empty_trash();

    false
}

fn service_check() {
    // Note: ControlMgmt::service_users() not ported (requires SHELL feature)

    if house_keeping(true) {
        return;
    }

    // nanosleep(&main_sleep, nullptr)
    thread::sleep(std::time::Duration::from_nanos(MAIN_SLEEP_NS));
}

// ============================================================================
// Validation (main.cc :972-:1060)
// ============================================================================

fn just_validate(_sc: &SnortConfig) -> bool {
    // Note: Full validation requires SnortConfig methods not yet fully landed:
    // - sc->test_mode()
    // - use_shell(sc)
    // - sc->daq_config->module_configs.empty()
    // - sc->read_mode() && !Trough::get_queue_size()
    // - !sc->read_mode() && !SFDAQ::get_input_spec(sc->daq_config, 0)
    // For this structural port, we return false (don't validate).
    false
}

// DEV-033 Phase 0: the set_mode tail leg (ground main.cc :1049-:1059) — the
// Commencing/Paused emission is the ONCE-PER-PROCESS ground face. Takes the
// world so the line rides the log_message face (the stream_stdout leg), not a
// bare println; `paused` is the RUN_FLAG__PAUSE bit read by the caller (the
// SnortWorld trait carries no config accessor).
pub fn set_mode<W: crate::main::snort_::SnortWorld>(world: &mut W, paused: bool) -> bool {
    // Note: Full set_mode requires:
    // - catch_enabled() / catch_test() (UNIT_TEST feature)
    // - get_parse_warnings() / get_parse_errors()
    // - FatalError()
    // - SnortConfig::get_main_conf()
    // - sc->conf_error_out()
    // - dump_msg_map(sc) / dump_rule_deps(sc) / dump_rule_meta(sc) / dump_rule_state(sc)
    // - just_validate(sc)
    // For this structural port, we walk the RUN_FLAG__PAUSE arm (main.cc
    // :1049-:1059) and return true (commence packet processing).
    if paused {
        // cc main.cc :1051 LogMessage("Paused; resume to start packet processing\n")
        world.log_message("Paused; resume to start packet processing\n");
    } else {
        // cc main.cc :1055 LogMessage("Commencing packet processing\n")
        world.log_message("Commencing packet processing\n");
    }
    true
}

// ============================================================================
// Handle pig state (main.cc :1062-:1132)
// ============================================================================

fn handle(pig: &mut Pig, swine: &mut u32, pending_privileges: &mut u32) {
    let state = if let Some(ref analyzer) = pig.analyzer {
        analyzer.get_state()
    } else {
        return;
    };

    match state {
        STATE_NEW => {
            pig.start();
        }
        STATE_INITIALIZED => {
            if pig.requires_privileged_start && *pending_privileges > 0 && !Snort::has_dropped_privileges() {
                if !pig.awaiting_privilege_change {
                    pig.awaiting_privilege_change = true;
                    *pending_privileges -= 1;
                }
                if *pending_privileges > 0 {
                    return;
                }
                // Note: Snort::drop_privileges() requires full wiring
                // Note: Snort::do_pidfile() requires full wiring
                // Note: main_broadcast_command(new ACStart()) requires Lua/ControlMgmt
                println!("Pig[{}]: INITIALIZED — requires privilege drop + ACStart wiring", pig.idx);
            } else {
                // Note: Snort::do_pidfile() requires full wiring
                // Note: pig.queue_command(new ACStart(), true) requires Analyzer::execute
                println!("Pig[{}]: INITIALIZED — requires do_pidfile + queue_command(ACStart) wiring", pig.idx);
            }
        }
        STATE_STARTED => {
            if !pig.requires_privileged_start && *pending_privileges > 0 && !Snort::has_dropped_privileges() {
                if !pig.awaiting_privilege_change {
                    pig.awaiting_privilege_change = true;
                    *pending_privileges -= 1;
                }
                if *pending_privileges > 0 {
                    return;
                }
                // Note: Snort::drop_privileges() requires full wiring
                // Note: Snort::do_pidfile() requires full wiring
                // Note: main_broadcast_command(new ACRun(paused)) requires Lua/ControlMgmt
                println!("Pig[{}]: STARTED — requires privilege drop + ACRun wiring", pig.idx);
            } else {
                // Note: Snort::do_pidfile() requires full wiring
                // Note: pig.queue_command(new ACRun(paused), true) requires Analyzer::execute
                println!("Pig[{}]: STARTED — requires do_pidfile + queue_command(ACRun) wiring", pig.idx);
            }
        }
        STATE_FAILED => {
            PIGS_FAILED.fetch_add(1, Ordering::Relaxed);
            // fallthrough
        }
        STATE_STOPPED => {
            pig.stop();
            *swine = swine.saturating_sub(1);
        }
        _ => {}
    }
}

// ============================================================================
// Main loop (main.cc :1134-:1250)
// ============================================================================

fn main_loop() {
    let mut _max_swine = 0u32;
    let swine = 0u32;
    let mut _pending_privileges = 0u32;

    // Note: SnortConfig::get_conf()->change_privileges() requires full wiring
    // Note: max_pigs = ThreadConfig::get_instance_max() requires ThreadConfig
    let _max_pigs = MAX_PIGS.load(Ordering::Relaxed);

    // Note: In read mode, prep all pigs from Trough
    // For this structural port, we skip the prep phase.

    // Main loop: while (swine or paused or (Trough::has_next() and !exit_requested))
    loop {
        let exit_requested = EXIT_REQUESTED_GLOBAL.load(Ordering::Relaxed);
        let paused = PAUSED.load(Ordering::Relaxed);

        // Note: Trough::has_next() requires Trough instance
        if swine == 0 && !paused && exit_requested {
            break;
        }

        // Note: In the full port, this would:
        // 1. int idx = main_read()
        // 2. If idx >= 0: handle(pigs[idx], swine, pending_privileges)
        //    - Update pigs_started[idx], pigs_running[idx] based on analyzer state
        //    - Decrement pending_privileges if no analyzer
        //    - Break if !swine and exit_requested
        // 3. If idx < 0: compute num_threads, count started/running pigs
        //    - Set pthreads_started, pthreads_running
        //    - LogMessage("All pthreads started\n") (REG_TEST)
        //    - LogMessage("Entering command shell\n") (SHELL)
        //    - Lazily prep from Trough::get_next()
        // 4. service_check()

        service_check();

        // For this structural port, break after one iteration
        break;
    }
}

// ============================================================================
// snort_main (main.cc :1252-:1290)
// ============================================================================

fn snort_main() {
    // Note: ControlMgmt::socket_init() requires SHELL feature

    // Apply thread policy (main.cc :1262)
    if let Some(_sc) = SnortConfig::get_conf() {
        // Note: apply_thread_policy requires LogEngine instance
        // For now, we just call get_instance_max which is the key dependency
    }

    // max_pigs = ThreadConfig::get_instance_max() (main.cc :1265)
    let max_pigs = ThreadConfig::get_instance_max();
    assert!(max_pigs > 0, "ThreadConfig::get_instance_max() must be > 0");

    // Start watchdog (main.cc :1268)
    crate::main::thread_config::start_watchdog();

    // constexpr unsigned max_grunts = static_cast<unsigned>(Analyzer::State::NUM_STATES);
    let max_grunts = 8u32; // STATE_NEW..STATE_FAILED = 8 states

    // pig_poke = new Ring<unsigned>((max_pigs*max_grunts)+1);
    // pigs = new Pig[max_pigs];
    // pigs_started = new bool[max_pigs];
    // pigs_running = new bool[max_pigs];
    if max_pigs > 0 {
        let ring = Ring::new((max_pigs * max_grunts + 1) as usize);
        *PIG_POKE.lock().unwrap_or_else(|e| e.into_inner()) = Some(ring);

        let pigs: Vec<Pig> = (0..max_pigs).map(|_| Pig::new()).collect();
        *PIGS.lock().unwrap_or_else(|e| e.into_inner()) = Some(pigs);
        *PIGS_STARTED.lock().unwrap_or_else(|e| e.into_inner()) = Some(vec![false; max_pigs as usize]);
        *PIGS_RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = Some(vec![false; max_pigs as usize]);
    }

    main_loop();

    house_keeping(false);
    reap_commands();

    // Note: Cleanup pigs, pigs_started, pigs_running, pig_poke
    // Note: ControlMgmt::socket_term() requires SHELL feature
}

// ============================================================================
// main() (main.cc :1292-:1315)
// ============================================================================

pub fn main() {
    // Note: set_mem_constraint_handler_s(log_safec_error) requires C memory constraints
    // Note: set_str_constraint_handler_s(log_safec_error) requires C string constraints

    // const char* s = getenv("SNORT_PROMPT");
    // if (s) prompt = s;
    // Note: prompt is handled by get_prompt()

    // set_thread_type(STHREAD_TYPE_MAIN);
    // Note: In the full port, this would call ProcessState::set_main_thread()
    // For this structural port, we log the intent.
    println!("set_thread_type(STHREAD_TYPE_MAIN) — requires ProcessState wiring");

    // Note: Snort::setup(argc, argv) requires CliConf + SnortWorld
    // For this structural port, we log the intent.
    println!("Snort::setup() — requires CliConf + SnortWorld wiring");

    // if (set_mode()) snort_main();
    // DEV-033 Phase 0: set_mode now takes (world, paused) — the real bin
    // (src/bin/snort.rs) drives the landed SnortWorld through it. This
    // structural reference face has no world, so it logs the intent only.
    println!("set_mode() / snort_main() — requires CliConf + SnortWorld wiring");

    // Note: Snort::cleanup() requires full wiring
    println!("Snort::cleanup() — requires full wiring");

    // return main_exit_code;
    // Note: main_exit_code is 0 for this structural port
}

// ============================================================================
// Tests (structural validation only)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pig_new() {
        let pig = Pig::new();
        assert!(pig.analyzer.is_none());
        assert!(!pig.awaiting_privilege_change);
        assert!(pig.requires_privileged_start);
        assert_eq!(pig.idx, u32::MAX);
    }

    #[test]
    fn test_pig_set_index() {
        let mut pig = Pig::new();
        pig.set_index(42);
        assert_eq!(pig.idx, 42);
    }

    #[test]
    fn test_get_prompt_default() {
        // Note: This test may fail if SNORT_PROMPT is set in the environment
        let prompt = get_prompt();
        assert!(!prompt.is_empty());
    }

    #[test]
    fn test_get_lazy_pig_empty() {
        let result = get_lazy_pig(0);
        assert!(result.is_none());
    }

    #[test]
    fn test_max_pigs_default() {
        let max_pigs = MAX_PIGS.load(Ordering::Relaxed);
        assert_eq!(max_pigs, 0);
    }

    #[test]
    fn test_exit_requested_default() {
        let exit_requested = EXIT_REQUESTED_GLOBAL.load(Ordering::Relaxed);
        assert!(!exit_requested);
    }

    #[test]
    fn test_paused_default() {
        let paused = PAUSED.load(Ordering::Relaxed);
        assert!(!paused);
    }

    #[test]
    fn test_ring_poke_read() {
        // Test that Ring::put and Ring::get work as expected
        let mut ring = Ring::new(4);
        ring.put(42);
        let val = ring.get(0);
        assert_eq!(val, 42);
    }

    #[test]
    fn test_ring_empty_get() {
        // Test that Ring::get returns the default value when empty
        let mut ring = Ring::new(4);
        let val = ring.get(99);
        assert_eq!(val, 99);
    }
}