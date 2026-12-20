pub mod analyzer;
pub mod command_registry; // Command Registry — the "AC wall"
pub mod lua_bindings; // Lua Bindings — main_* Lua C-function callbacks
pub mod numa;
pub mod policy;
pub mod processp;
pub mod reload_tracker;
pub mod shellp;
pub mod snort_;
pub mod snort_types; // U66 — main/snort_types.h (82 L) — Port type alias
pub mod thread;
pub mod thread_config;
pub mod modules;
pub mod snort_module;
pub mod snort_configp;
pub mod analyzer_command;
pub mod help;
pub mod network_module;
pub mod ac_shell_cmd;
pub mod alt_signal_stack;
pub mod oops_handler;
pub mod reload_tuner;
pub mod stats_dump;
pub mod stats_output_format;
#[path = "stats_time.rs"]
pub mod stats_time;
pub mod swapper;
pub mod spine_world; // Option A packet spine — the crate's first concrete SnortWorld impl

pub mod main_header; // row 1052 — main.h (67 L)

// main.cc.rs — Phase 7 structural port (1315 L ground)
// Note: filename has dots, so we use #[path] attribute
#[path = "main.cc.rs"]
pub mod main_cc;
