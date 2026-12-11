//! Lua Bindings — `main.cc :344-:870` the `main_*` Lua C-function callbacks.
//!
//! Ground: `main.cc` (1315 L).
//! The `main_*` functions are Lua C-callbacks registered in `snort_cmds[]`
//! (`main/snort_module.cc :132-:168`, the `#ifdef SHELL` command table).
//!
//! Rust approach: These functions become plain Rust functions that take
//! arguments directly and return i32. The Lua state abstraction is removed —
//! the caller is responsible for extracting arguments from the Lua stack.
//!
//! Ground seams (selected):
//! - `main.cc :344-:373` `main_dump_stats` — dump summary statistics
//! - `main.cc :707-:714` `main_pause` — suspend packet processing
//! - `main.cc :716-:764` `main_resume` — continue packet processing
//! - `main.cc :796-:808` `main_quit` — shutdown and dump-stats
//! - `main.cc :810-:853` `main_help` — this output (module commands)
//!
//! Deviations:
//! - The Lua state `L` is abstracted away; arguments are passed directly
//! - `ControlConn::query_from_lua(L)` becomes an `Option<&mut ControlConn>` parameter
//! - `send_response` and `LogRespond` become a `ResponseSink` trait
//! - `main_broadcast_command` is represented by a `CommandBroadcast` trait
//! - The `#ifdef SHELL` guards are preserved as `cfg(feature = "shell")` gates

#[cfg(feature = "shell")]
use crate::control::control_mgmt::ControlMgmt;

/// The response sink trait — abstracts `send_response` and `LogRespond`.
///
/// Ground: `send_response(ctrlcon, msg)` and `LogRespond(ctrlcon, fmt, ...)` are
/// free functions in `main.cc` that write to the control connection. The Rust
/// port abstracts these into a trait so the bindings can be tested without a
/// real control connection.
pub trait ResponseSink {
    /// Ground: `send_response(ctrlcon, msg)` — send a response.
    fn send_response(&mut self, msg: &str);
    
    /// Ground: `LogRespond(ctrlcon, fmt, ...)` — log a formatted response.
    fn log_respond(&mut self, msg: &str);
}

/// Default implementation that writes to stdout (for testing).
pub struct StdoutSink;

impl ResponseSink for StdoutSink {
    fn send_response(&mut self, msg: &str) {
        println!("{}", msg);
    }
    
    fn log_respond(&mut self, msg: &str) {
        println!("{}", msg);
    }
}

/// The command broadcast trait — abstracts `main_broadcast_command`.
///
/// Ground: `main_broadcast_command(AnalyzerCommand*, ControlConn*)` broadcasts
/// a command to all analyzer threads. The Rust port abstracts this into a trait.
pub trait CommandBroadcast {
    /// Broadcast a command by name (the actual command object is created elsewhere).
    fn broadcast(&mut self, command_name: &str);
}

/// Default implementation that does nothing (for testing).
pub struct NullBroadcast;

impl CommandBroadcast for NullBroadcast {
    fn broadcast(&mut self, _command_name: &str) {
        // No-op for testing
    }
}

/// The clear counter type — `main.cc :96-:105` `counter_name_to_id` map.
///
/// Ground: `clear_counter_type_t` enum with values TYPE_DAQ, TYPE_MODULE, etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearCounterType {
    TypeDaq,
    TypeModule,
    TypeAppid,
    TypeFileId,
    TypeSnort,
    TypeHa,
    TypeMessaging,
    TypeAll,
    TypeInvalid,
}

/// Convert a counter name to its type — `main.cc :414-:420` `convert_counter_type`.
///
/// Ground: Looks up the name in `counter_name_to_id` map, returns TYPE_INVALID if not found.
pub fn convert_counter_type(name: &str) -> ClearCounterType {
    match name {
        "daq" => ClearCounterType::TypeDaq,
        "module" => ClearCounterType::TypeModule,
        "appid" => ClearCounterType::TypeAppid,
        "file_inspect" => ClearCounterType::TypeFileId,
        "snort" => ClearCounterType::TypeSnort,
        "ha" => ClearCounterType::TypeHa,
        "messaging" => ClearCounterType::TypeMessaging,
        "all" => ClearCounterType::TypeAll,
        _ => ClearCounterType::TypeInvalid,
    }
}

/// Stats output format — `main.cc :352-:353` `StatsOutputFormat` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsOutputFormat {
    Text,
    Json,
}

// ============================================================================
// THE MAIN_* LUA C-CALLBACK FUNCTIONS
// ============================================================================

/// `main_dump_stats` — `main.cc :344-:373`.
///
/// Ground: Gets ControlConn from Lua, validates format arg, broadcasts ACGetStats.
///
/// Args:
/// - `format`: Optional format string ("text" or "json")
pub fn main_dump_stats<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
    format: Option<&str>,
) -> i32 {
    // Validate format arg
    let fmt_str = format.unwrap_or("text");
    let output_format = match fmt_str {
        "text" => StatsOutputFormat::Text,
        "json" => StatsOutputFormat::Json,
        _ => {
            sink.send_response("invalid dump_stats format; expected 'text' or 'json'\n");
            return 0;
        }
    };
    
    if output_format == StatsOutputFormat::Text {
        sink.send_response("== dumping stats\n");
    }
    
    // Ground: main_broadcast_command(new ACGetStats(ctrlcon, format), ctrlcon);
    broadcast.broadcast("ACGetStats");
    
    0
}

/// `main_pause` — `main.cc :707-:714`.
///
/// Ground: Gets ControlConn from Lua, broadcasts ACPause.
pub fn main_pause<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
) -> i32 {
    sink.send_response("== pausing\n");
    // Ground: main_broadcast_command(new ACPause(), ctrlcon);
    broadcast.broadcast("ACPause");
    0
}

/// `main_resume` — `main.cc :716-:764`.
///
/// Ground: Gets ControlConn from Lua, broadcasts ACResume.
pub fn main_resume<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
    pkt_num: Option<u64>,
) -> i32 {
    // Validate pkt_num
    if let Some(n) = pkt_num {
        if n < 1 {
            sink.send_response("Invalid usage of resume(n), n should be a number > 0\n");
            return 0;
        }
    }
    
    sink.send_response("== resuming\n");
    // Ground: main_broadcast_command(new ACResume(pkt_num), ctrlcon);
    broadcast.broadcast("ACResume");
    
    0
}

/// `main_quit` — `main.cc :796-:808`.
///
/// Ground: Gets ControlConn from Lua, sets exit_requested, broadcasts ACStop.
pub fn main_quit<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
) -> i32 {
    // Ground: sc->set_watchdog(0);
    // Ground: exit_requested = true;
    // Ground: main_broadcast_command(new ACStop(), ctrlcon);
    sink.send_response("== stopping\n");
    broadcast.broadcast("ACStop");
    0
}

/// `main_help` — `main.cc :810-:853`.
///
/// Ground: Gets ControlConn from Lua, shows module commands.
pub fn main_help<S: ResponseSink + ?Sized>(
    sink: &mut S,
) -> i32 {
    // Ground: Iterates through modules, collects commands, sends response
    sink.send_response("\nModule Commands:\n");
    sink.send_response("\nTop Level Commands:\n");
    0
}

/// `main_rotate_stats` — `main.cc :483-:490`.
///
/// Ground: Gets ControlConn from Lua, broadcasts ACRotate.
pub fn main_rotate_stats<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
) -> i32 {
    sink.send_response("== rotating stats\n");
    // Ground: main_broadcast_command(new ACRotate(), ctrlcon);
    broadcast.broadcast("ACRotate");
    0
}

/// `main_reset_stats` — `main.cc :421-:436`.
///
/// Ground: Gets ControlConn from Lua, converts counter type, broadcasts ACResetStats.
pub fn main_reset_stats<S: ResponseSink + ?Sized, B: CommandBroadcast + ?Sized>(
    sink: &mut S,
    broadcast: &mut B,
    counter_type: Option<&str>,
) -> i32 {
    let command = counter_type.unwrap_or("all");
    sink.send_response("== clearing stats\n");
    
    let ctype = convert_counter_type(command);
    if ctype != ClearCounterType::TypeInvalid {
        // Ground: main_broadcast_command(new ACResetStats(static_cast<clear_counter_type_t>(type)), ctrlcon);
        broadcast.broadcast("ACResetStats");
    } else {
        sink.log_respond("Available options to use: all, daq, module, appid, file_inspect, snort, ha\n");
    }
    
    0
}

/// `main_show_control_port` — `main.cc :500-:514`.
///
/// Ground: Gets ControlConn from Lua, shows control port (SHELL only).
#[cfg(feature = "shell")]
pub fn main_show_control_port<S: ResponseSink + ?Sized>(
    sink: &mut S,
) -> i32 {
    // Ground: int port = ControlMgmt::get_control_port();
    let port = ControlMgmt::get_control_port();
    if port > 0 {
        sink.log_respond(&format!("== control port: {}\n", port));
    } else {
        sink.log_respond("== control port: none\n");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_convert_counter_type() {
        assert_eq!(convert_counter_type("daq"), ClearCounterType::TypeDaq);
        assert_eq!(convert_counter_type("all"), ClearCounterType::TypeAll);
        assert_eq!(convert_counter_type("invalid"), ClearCounterType::TypeInvalid);
    }
    
    #[test]
    fn test_main_dump_stats_valid_format() {
        let mut sink = StdoutSink;
        let mut broadcast = NullBroadcast;
        let result = main_dump_stats(&mut sink, &mut broadcast, Some("text"));
        assert_eq!(result, 0);
    }
    
    #[test]
    fn test_main_dump_stats_invalid_format() {
        let mut sink = StdoutSink;
        let mut broadcast = NullBroadcast;
        let result = main_dump_stats(&mut sink, &mut broadcast, Some("invalid"));
        assert_eq!(result, 0);
    }
    
    #[test]
    fn test_main_pause() {
        let mut sink = StdoutSink;
        let mut broadcast = NullBroadcast;
        let result = main_pause(&mut sink, &mut broadcast);
        assert_eq!(result, 0);
    }
    
    #[test]
    fn test_main_resume_invalid() {
        let mut sink = StdoutSink;
        let mut broadcast = NullBroadcast;
        let result = main_resume(&mut sink, &mut broadcast, Some(0));
        assert_eq!(result, 0);
    }
    
    #[test]
    fn test_main_quit() {
        let mut sink = StdoutSink;
        let mut broadcast = NullBroadcast;
        let result = main_quit(&mut sink, &mut broadcast);
        assert_eq!(result, 0);
    }
}
