// reputation_commands — ported from network_inspectors/reputation/reputation_commands.h (28 L / 1217 B, md5 0dc36f94ffa25b081e1766a380f1192e)
//                                                 + network_inspectors/reputation/reputation_commands.cc (93 L / 2831 B, md5 cf49014a509b542432f72c2ee7c7df2b)
//
// FACES LANDED (row 925):
//   reputation_cmds() function (h :23 — extern const Command[])
//
// DEVIATIONS (row 925):
//   - snort::Command[] (h :23) folded — the Command array is not yet ported;
//     the C face uses Command which is landed but the reputation-specific commands are stubs.
//     The Rust face returns a raw pointer placeholder via a function (thread-safe).
//   - ReputationReload inner class (cc :34-:71) not landed — the C face inherits AnalyzerCommand
//     which is landed but the reputation-specific logic is stubs.
//   - reload(lua_State*) function (cc :73-:84) not landed — the C face calls ControlConn::query_from_lua
//     and PigPen::get_inspector which are stubs.
//   - The C file defines a reload command for the reputation inspector; the Rust face is a no-op
//     placeholder (the reputation inspector is not yet ported).

/// h :23 `extern const snort::Command reputation_cmds[];`
/// The C face defines an array of commands; the Rust face returns a raw pointer placeholder.
pub fn reputation_cmds() -> *mut std::os::raw::c_void {
    std::ptr::null_mut() // stub: the Command array is not yet ported
}