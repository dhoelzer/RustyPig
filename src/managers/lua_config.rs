//! lua_config — the snort.lua LOAD+EVAL leg (the ground `Shell::load_config`
//! essence), landed 2026-12-23.
//!
//! Ground faces (READ-ONLY @ /opt/data/snort3-src):
//!   * src/main/sh-ell.cc md5 cb7f74e836c4e91542f89fdf0f8d9c10, 944 L:
//!     - `Shell::load_config(config_file, load_in_sandbox)` (sh-ell.cc :527):
//!       (a) under sandbox, open the file and reject when the FIRST byte is
//!       27 (0x1B, ESC — compiled Lua bytecode): ParseError
//!       "bytecode is not allowed %s\n" (sh-ell.cc :530-:537);
//!       (b) `luaL_loadfile(lua, config_file)` -> on failure ParseError
//!       "can't load %s: %s\n" (sh-ell.cc :540-:544);
//!       (c) `lua_pcall(lua, 0, 0, 0)` -> on failure ParseError
//!       "can't init %s: %s\n" (sh-ell.cc :552-:556).
//!   * src/parser/parser.cc md5 a5971227f684eb2217792851a96a46f3:
//!     `ParseSnortConf` (:327) skips the file leg when `*fname` is empty
//!     (parser.cc :355-:358), else `sh->set_file(fname)` (sh-ell.cc :603) and
//!     the actual eval rides `Shell::configure()` (sh-ell.cc :620+) ->
//!     `load_config(path, load_in_sandbox)` where load_in_sandbox =
//!     `!lua_sandbox.empty()` (sh-ell.cc :620+).
//!
//! This module ports the ESSENCE (reject 0x1B-leading bytecode, load the
//! file into a lua_State, pcall it, surface load/eval errors as strings) —
//! NOT the whole Shell/policy_map/ConfigData machinery. The Lua engine is
//! the `mlua` crate with the `luajit` feature: the Rust binding of the same
//! external LuaJIT dependency the ground uses (cmake/FindLuaJIT.cmake;
//! src/lua/lua.h includes <lua.hpp>), per user directive 2026-12-23. NO
//! hand-rolled Lua parser/lexer exists or may exist (user directive).
//!
//! Parity twin: tests/lua_config_parity_test.rs.

use mlua::Lua;

/// The ground ESC byte: `ifstream::get() == 27` (sh-ell.cc :530). 27 == 0x1B
/// is the first byte of a compiled Lua bytecode blob (the LUAC signature
/// 0x1B 'L' 'U' 'a'); snort.lua must be SOURCE text, so the sandbox leg
/// rejects it.
pub const LUA_BYTECODE_ESCAPE: u8 = 0x1B;

/// The ground Shell::load_config essence, split into the two error faces
/// the port surfaces: "can't load %s: %s" (the luaL_loadfile arm,
/// sh-ell.cc :540-:544) and "can't init %s: %s" (the lua_pcall arm,
/// sh-ell.cc :552-:556). The bytecode arm is checked BEFORE this fn runs
/// (see `eval_lua_config`), mirroring sh-ell.cc :528-:538.
#[derive(Debug)]
pub enum LuaConfigError {
    /// "bytecode is not allowed %s\n" — the ESC-first-byte reject arm
    /// (sh-ell.cc :530-:537).
    Bytecode(String),
    /// "can't load %s: %s\n" — the luaL_loadfile leg (sh-ell.cc :540-:544).
    Load(String, String),
    /// "can't init %s: %s\n" — the lua_pcall leg (sh-ell.cc :552-:556).
    Init(String, String),
}

impl LuaConfigError {
    /// The ParseError-equivalent text (ground format strings carry the \n,
    /// sh-ell.cc :534/:542/:554 — the port's log faces keep that convention).
    pub fn message(&self) -> String {
        match self {
            LuaConfigError::Bytecode(p) => format!("bytecode is not allowed {}\n", p),
            LuaConfigError::Load(f, e) => format!("can't load {}: {}\n", f, e),
            LuaConfigError::Init(f, e) => format!("can't init {}: {}\n", f, e),
        }
    }
}

impl std::fmt::Display for LuaConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for LuaConfigError {}

/// The ground `Shell::load_config` essence (sh-ell.cc :527-:560): reject
/// 0x1B-leading bytecode, load the file into a fresh lua_State, pcall it,
/// and hand the EVALUATED state back to the caller (the Lua globals the
/// snort.lua set are the config keys the follow-up unit maps into
/// SnortConfig). The mlua::Lua is movable and returned ALIVE — the caller
/// keeps it (never dropped here).
///
/// The ground's two error arms map 1:1 onto mlua 0.12's two-phase call:
/// `LuaChunk::into_function()` forces compilation (the ground's
/// luaL_loadfile arm, sh-ell.cc :540-:544 -> "can't load %s: %s"), and
/// `Function::call` is the pcall (the ground's lua_pcall arm,
/// sh-ell.cc :552-:556 -> "can't init %s: %s"). mlua 0.12 has no
/// `load_file`; the file is read here (the ground's luaL_loadfile reads
/// the file itself).
///
/// The ground's `load_in_sandbox` gate (sh-ell.cc :528) is the only arm
/// that rejects bytecode. This port's posture: the spine always sandboxes
/// the snort.lua leg (there is no lua_sandbox string landed yet —
/// sh-ell.cc :620 computes load_in_sandbox = !lua_sandbox.empty(); the
/// empty case rides the follow-up unit), so the check defaults to ON.
pub fn eval_lua_config(path: &str) -> Result<Lua, LuaConfigError> {
    // (a) sh-ell.cc :528-:538 — the sandbox bytecode reject leg: the exact
    // ground ParseError text "bytecode is not allowed %s\n" (sh-ell.cc :534).
    // An unreadable file is NOT a bytecode reject: the ground's ifstream
    // get() hits eof and falls through to luaL_loadfile, which then fails
    // with the file-open error — mirror that with the "can't load" arm.
    let src = match std::fs::read(path) {
        Ok(src) => src,
        Err(e) => return Err(LuaConfigError::Load(path.to_string(), e.to_string())),
    };
    // The ground reads the FIRST byte via ifstream::get() == 27 (sh-ell.cc
    // :530); an empty file hits eof (!= 27) and falls through to the load
    // arm, which is exactly what this does (n == 0 -> no reject).
    if src.first() == Some(&LUA_BYTECODE_ESCAPE) {
        return Err(LuaConfigError::Bytecode(path.to_string()));
    }

    // (b) sh-ell.cc :540-:544 — the luaL_loadfile arm: compile the chunk.
    // mlua's load() defers compilation; into_function() forces it (the
    // ground's luaL_loadfile leg). set_name carries the file path into lua
    // error messages (the ground's chunkname is the config_file, :541).
    let lua = Lua::new();
    let chunk = lua.load(src).set_name(path.to_string());
    let func = match chunk.into_function() {
        Ok(f) => f,
        Err(e) => return Err(LuaConfigError::Load(path.to_string(), e.to_string())),
    };
    // (c) sh-ell.cc :552-:556 — `lua_pcall(lua, 0, 0, 0)`: call with no args,
    // no returns (the pcall arm).
    if let Err(e) = func.call::<()>(()) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }
    Ok(lua)
}

/// Helper (twin/spine read face): read a STRING global off the evaluated
/// state (the `HOME_NET = '...'` snort.lua face). None when absent or not a
/// string (the ground's lua_getglobal + type-check posture).
pub fn get_string_global(lua: &Lua, name: &str) -> Option<String> {
    lua.globals().get::<String>(name).ok()
}

/// Helper (twin/spine read face): read a BOOL field of a TABLE global
/// (the `alert_fast = { file = true }` snort.lua face). None when the table
/// global is absent, the field is absent, or the field is not a boolean.
pub fn get_bool_table_field(lua: &Lua, table: &str, field: &str) -> Option<bool> {
    let t: mlua::Table = lua.globals().get(table).ok()?;
    t.get::<bool>(field).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("lua_config_mod_tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn eval_sets_globals() {
        let p = tmp(
            "mod_ok.lua",
            b"HOME_NET = '10.0.0.0/8'\nalert_fast = { file = true }\n",
        );
        let lua = eval_lua_config(p.to_str().unwrap()).expect("eval ok");
        assert_eq!(get_string_global(&lua, "HOME_NET").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(get_bool_table_field(&lua, "alert_fast", "file"), Some(true));
    }

    #[test]
    fn bytecode_first_byte_rejected() {
        let p = tmp("mod_bc.lua", &[0x1B, b'L', b'U', b'a']);
        let err = eval_lua_config(p.to_str().unwrap()).unwrap_err();
        assert!(err.message().contains("bytecode is not allowed"));
    }

    #[test]
    fn syntax_error_is_an_error_not_a_panic() {
        let p = tmp("mod_syntax.lua", b"HOME_NET = = '10.0.0.0/8'\n");
        assert!(eval_lua_config(p.to_str().unwrap()).is_err());
    }
}