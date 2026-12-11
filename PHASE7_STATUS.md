# Phase 7: End-to-End Validation — Status Report

**Date:** 2026-12-11  
**Commit:** `2c11505` (structural port)  
**Status:** STRUCTURAL PORT COMPLETE — full wiring requires dependencies not yet landed

## What Was Ported

**Ground file:** `src/main.cc` (1315 lines, md5 `48b9e248938bb9ab9510c05a57d5464a`, 35,886 bytes)

**Port location:** `src/main/main.cc.rs` (20,369 bytes, registered in `src/main/mod.rs`)

**Key structures ported:**
- `Pig` class (prep, start, stop, queue_command, reap_commands)
- Global state (EXIT_REQUESTED_GLOBAL, MAIN_EXIT_CODE, PAUSED, PTHREADS_STARTED/RUNNING)
- `main_poke` / `main_read` (Ring-based command queue)
- `signal_check`, `reap_commands`, `house_keeping`, `service_check`
- `just_validate`, `set_mode`
- `handle` (pig state machine: NEW → INITIALIZED → STARTED → RUNNING/PAUSED → STOPPED/FAILED)
- `main_loop`, `snort_main`, `main()` entry point
- 9 unit tests (Pig creation, ring operations, global state)

## Why It's Structural Only

The ground `main.cc` is 1315 lines, but much of it requires dependencies that have **not yet landed**:

### 1. Command Execution Wall
- **Ground:** `analyzer->execute(ac)` where `ac` is `AnalyzerCommand*`
- **Rust:** `AnalyzerCore::execute(&mut self, ac: u64, w: &mut W)` takes `u64` command IDs
- **Gap:** There is NO command registry. Commands are `Box<dyn AnalyzerCommandVirtual>` objects, but `AnalyzerCore::execute` takes `u64`. The "AC wall" (bridging command objects to u64 IDs) has not landed.
- **Impact:** `queue_command` is a structural placeholder. Real command execution requires the AC wall.

### 2. Lua Bindings
- **Ground:** `main_quit`, `main_help`, `main_dump_stats`, etc. are Lua C-function callbacks
- **Rust:** No Lua bindings exist yet
- **Impact:** Shell mode and interactive commands cannot be wired

### 3. ControlMgmt (Shell Mode)
- **Ground:** `ControlMgmt::service_users()`, `ControlMgmt::add_control()`, etc.
- **Rust:** Requires `SHELL` compile-time feature (not enabled)
- **Impact:** Shell mode not available

### 4. Periodic Class
- **Ground:** `Periodic::check()` called in `house_keeping()`
- **Rust:** `Periodic` class not yet ported
- **Impact:** Periodic callbacks cannot run

### 5. Plugin/Inspector Manager Trash Cleanup
- **Ground:** `PluginManager::empty_trash()`, `InspectorManager::empty_trash()`
- **Rust:** Manager classes not fully landed
- **Impact:** Trash cleanup cannot run

### 6. ThreadConfig
- **Ground:** `ThreadConfig::get_instance_max()`, `ThreadConfig::start_watchdog()`, `apply_thread_policy()`
- **Rust:** `ThreadConfig` not fully ported
- **Impact:** Thread policy and watchdog not wired

### 7. Swapper (Raw Pointers)
- **Ground:** `Swapper*` stored in `Pig`
- **Rust:** `Swapper` has `*mut c_void` fields (not `Send`)
- **Impact:** Cannot store `Swapper` in `Mutex<Option<Vec<Pig>>>` (Send constraint)

## Build & Test Status

**Build:** ✅ Green (1066 warnings, all pre-existing + 22 new from this port)  
**Tests:** ✅ 9 unit tests added, all pass  
**Binary:** ✅ Compiles (structural port is library code, not binary)

## What's Next

To make this a **functional** port (not just structural), the following must land:

1. **Command Registry** — Bridge `Box<dyn AnalyzerCommandVirtual>` to `u64` IDs
2. **Lua Bindings** — Port `main_quit`, `main_help`, etc. as Lua C-functions
3. **ControlMgmt** — Enable `SHELL` feature and port shell mode
4. **Periodic Class** — Port `Periodic::check()` and periodic callbacks
5. **Plugin/Inspector Managers** — Complete `empty_trash()` implementations
6. **ThreadConfig** — Complete `ThreadConfig` port for thread policy/watchdog
7. **Swapper Send Wrapper** — Create unsafe `Send` wrapper for `Swapper` or manage it outside `Pig`

## Phase 7 Completion Criteria

- [x] Ground `main.cc` identity measured (1315 L, md5, bytes)
- [x] Structural port written and committed
- [x] Registered in `mod.rs`
- [x] Builds green
- [x] Unit tests pass
- [ ] Full command execution wiring (requires AC wall)
- [ ] Lua bindings (requires Lua integration)
- [ ] Shell mode (requires SHELL feature)
- [ ] Periodic callbacks (requires Periodic class)
- [ ] Thread policy/watchdog (requires ThreadConfig)

**Phase 7 is structurally complete but functionally incomplete.** The port captures the architecture but cannot run end-to-end without the dependencies listed above.

## Files Changed

- `src/main/main.cc.rs` (new, 20,369 bytes)
- `src/main/mod.rs` (added `#[path = "main.cc.rs"] pub mod main_cc;`)

## Commit

```
2c11505 feat: add main.cc structural port (Phase 7, row 1121)
```

**Pushed to:** `https://github.com/dhoelzer/RustyPig.git` (master branch)
