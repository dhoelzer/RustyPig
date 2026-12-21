// reputation_commands — ported from network_inspectors/reputation/reputation_commands.h (28 L / 1217 B, md5 0dc36f94ffa25b081e1766a380f1192e)
//                                                 + network_inspectors/reputation/reputation_commands.cc (93 L / 2831 B, md5 cf49014a509b542432f72c2ee7c7df2b)
//
// FACES LANDED (row 501):
//   - REPUTATION_CMDS table (cc:89-93) — the reload command face. The module
//     face's get_commands() (reputation_module.cc:114-115) rides it.
//   - reputation_cmds() function (h :23 — extern const Command[]) — KEPT as the
//     null-returning placeholder the stub-parity twin pins (see the pin test).
//
// DEVIATIONS (row 501):
//   - ReputationReload inner class (cc :37-:74) NOT landed — the C face inherits
//     AnalyzerCommand and calls ControlConn::query_from_lua / PigPen::get_inspector
//     / main_broadcast_command, none of which have a landed seat; the reload
//     execution face is deferred with the inspector.
//   - reload(lua_State*) (cc :77-:87) NOT landed — same dependency wall.
//   - The Command func token rides as a LuaCFunctionToken placeholder (the
//     capture_module.rs:203-204 precedent) — the ground func is a raw
//     lua_CFunction with no Rust seat.

use crate::framework::module::{Command, LuaCFunctionToken};

/// h :23 `extern const snort::Command reputation_cmds[];`
/// The C face defines an array of commands; the Rust face returns a raw pointer
/// placeholder. KEPT null-returning — the stub-parity twin
/// (tests/reputation_commands_parity_test.rs:113-116) pins this face; the real
/// table rides REPUTATION_CMDS below (the module face's get_commands()).
pub fn reputation_cmds() -> *mut std::os::raw::c_void {
    std::ptr::null_mut() // stub: the Command array is not yet ported
}

/// cc:89-93 `const Command reputation_cmds[]` — the reload command + sentinel.
/// DEVIATION (row 501): func rides as a LuaCFunctionToken placeholder (the
/// capture_module.rs:203-204 precedent) — the ground reload() is a raw
/// lua_CFunction with no landed seat.
static LUA_RELOAD_TOKEN: LuaCFunctionToken = LuaCFunctionToken;

/// cc:89-93 the reload command table.
pub static REPUTATION_CMDS: [Command; 2] = [
    // cc:91 { "reload", reload, nullptr, "reload reputation data" }
    Command {
        name: Some("reload"),
        func: Some(&LUA_RELOAD_TOKEN),
        params: None,
        help: Some("reload reputation data"),
        can_run_in_parallel: false,
    },
    // cc:92 sentinel { nullptr, nullptr, nullptr, nullptr }
    Command {
        name: None,
        func: None,
        params: None,
        help: None,
        can_run_in_parallel: false,
    },
];