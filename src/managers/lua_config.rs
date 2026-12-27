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
//!
//! ## `include` global (unit E1, landed 2026-12-26)
//!
//! Stock Snort3 `snort.lua` files open with `include 'snort_defaults.lua'`
//! (ground lua/snort.lua :30) and `include(tweaks .. '.lua')` (:280), so EVERY
//! production config needs the `include` global. Ground defines `include` as a
//! LUA-level function in src/main/bootstrap.lua :96-:139 (md5
//! f103eca0a25ddfbf9066dfc9b71947e2), loaded into the state by
//! `load_string(lua_bootstrap, false, "bootstrap")` (sh-ell.cc :586) — it is
//! NOT registered with lua_setglobal/lua_pushcfunction anywhere in
//! src/main/ (the brief's sh-ell.cc/modules.cc/parse_stream.cc hypothesis is
//! REFUTED by measurement; those "include" hits are the C++ RULES-file
//! include keyword, parse_conf.cc :200-:225 `parse_include`, a different
//! mechanism). The port therefore registers `include` as a Rust closure on the
//! mlua state (see `register_include`), because ground's bootstrap.lua body
//! leans on `ffi.C.push_include_path` (bootstrap.lua :101) and mlua's
//! `Lua::new()` loads `StdLib::ALL_SAFE`, which EXCLUDES the ffi library
//! (mlua stdlib.rs :106: `ALL_SAFE = (1<<30)-1`, the ffi bit is :30). The
//! closure reuses the SAME path-resolution ladder the ground rides —
//! `parser::parse_conf::ParseConf::get_config_file` (parse_conf.rs :294-:324,
//! the landed port of parse_conf.cc :170-:198) — and executes the resolved
//! file with the state's own `dofile` (bootstrap.lua :126), which is LuaJIT's
//! `luaL_loadfile`+`lua_call` (lib_base.c :452-:461) and reproduces the exact
//! ground error strings (lj_load.c :110 "cannot open %s: %s").
//!
//! DOCUMENT-DEFERRED (additional ground `include` semantics, cited):
//!  * `_snort_path` stack — bootstrap.lua :75-:94 (path_push/path_pop/path_top)
//!    + :103/:137. `path_top` has NO consumer in the stock lua/ tree or
//!    src/main/*.lua (measured: grep finds only the bootstrap.lua definitions),
//!    so the stack is unobservable for config includes; deferred.
//!  * `ips.includer` / `file_inspect.includer` bookkeeping — bootstrap.lua
//!    :129-:135. That includer tracking feeds the rules/module layer
//!    (module_manager.cc :671-:681 `set_includer`), not the config-include
//!    core; the `ips`/`file_inspect` globals are absent during snort.lua eval,
//!    so the legs are no-ops here; deferred with the rules layer.
//!  * the sandbox branch — bootstrap.lua :105-:124 (`sandbox_env` + loadstring +
//!    setfenv). The port has no lua_sandbox string yet (load_in_sandbox =
//!    !lua_sandbox.empty(), sh-ell.cc :620+); stock configs ride the NON-sandbox
//!    `dofile` arm (bootstrap.lua :126), which is what `register_include`
//!    implements; the sandbox arm is deferred with the lua_sandbox unit.
//!  * `-I` include_path threading — the "I" rung (parse_conf.cc :156-:162) reads
//!    `ctx.conf.include_path` (default ""). The world's `-I` value lives on the
//!    CLI mirror (snort_module.rs :1560 `sc.set_include_path`) / real
//!    SnortConfig (snort_configp.rs :429), not yet reachable from this eval
//!    seam; deferred (the "F"/"C"/"W" rungs still resolve stock configs).
//!  * the Loading/Finished parse-location logs ride the ctx's OWN LogEngine,
//!    not the world transcript (eval_lua_config is a free fn over a fresh
//!    state). Include ERRORS still surface through the top-level "can't init"
//!    arm (sh-ell.cc :552-:556) because the dofile error propagates to the
//!    chunk call; only the cosmetic Loading/Finished lines are local.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::rc::Rc;

use mlua::{Function, Lua, Table, Value};

use crate::log::messages::LogEngine;
use crate::managers::module_manager::ModuleManager;
use crate::parser::config_file::ConfFiles;
use crate::parser::parse_conf::{ParseConf, SnortConfig as ParseConfSnortConfig};

/// The whitelist sink: collects words from whitelist_append/add_prefix calls
/// (unit E1b, 2026-12-27). Ground semantics (bootstrap.lua :34-:54 +
/// module_manager.cc :647-:655): iterate words via gmatch("%S+"), filter
/// strings matching ^%a, branch on is_prefix. The sink mirrors the ground's
/// three-list ladder (shell.cc :904-:916): is_prefix → prefix list, else
/// main allowlist.
///
/// DOCUMENT-DEFERRED: the ground's canonical sink is `Shell::allowlist_update`
/// (shell.cc :904-:916, ported at shellp.rs :515), which selects between
/// allowlist_prefixes / internal_allowlist / allowlist based on is_prefix +
/// the bootstrapped flag (shell.cc :592). That sink is UNREACHABLE from this
/// eval seam: the seam is a free function over a fresh `mlua::Lua` with no
/// ShellWorld handle, `SpineWorld` carries no Shell-pool field, and the caller
/// drops the state after eval (spine_world.rs :1069). Until a unit threads a
/// Shell/ShellWorld reference into `parse_snort_conf`, the words land in this
/// seam-local sink instead.
///
/// The sink is stored on the state via `Lua::set_app_data` (state.rs :2304)
/// and readable through the public `whitelist_sink(lua)` face below, so a
/// caller holding the returned state can consult the collected words
/// (twin-test face). The bootstrapped-flag arm (internal_allowlist) is
/// unobservable here: config-time words always land in the main allowlist
/// per the ground's ctor ordering (shell.cc :592 sets bootstrapped=true
/// BEFORE config eval), so the seam-local sink's main/prefix split is the
/// faithful projection.
#[derive(Debug, Default, Clone)]
pub struct WhitelistSink {
    /// Main allowlist words (is_prefix = false): ground shell.cc :907-:908
    /// (the `!bootstrapped` → internal_allowlist arm does NOT ride here —
    /// config-time words land in the main allowlist per shell.cc :592
    /// bootstrapped=true BEFORE config eval).
    main: BTreeSet<String>,
    /// Prefix allowlist words (is_prefix = true): ground shell.cc :905-:906.
    prefixes: BTreeSet<String>,
}

impl WhitelistSink {
    /// Append a word to the appropriate list (ground shell.cc :904-:916).
    pub fn append(&mut self, word: &str, is_prefix: bool) {
        if word.is_empty() {
            return; // ground shell.cc :911 `if (s) wlist->emplace(s)` null-skip
        }
        if is_prefix {
            self.prefixes.insert(word.to_string());
        } else {
            self.main.insert(word.to_string());
        }
    }

    /// Read face: the main allowlist words (sorted, ground BTreeSet order).
    pub fn main_words(&self) -> Vec<String> {
        self.main.iter().cloned().collect()
    }

    /// Read face: the prefix allowlist words (sorted).
    pub fn prefix_words(&self) -> Vec<String> {
        self.prefixes.iter().cloned().collect()
    }
}

/// Read face (twin-test / spine): the `WhitelistSink` stored on a state
/// produced by `eval_lua_config_with_context` (unit E1b). Returns `None` for
/// states produced by any other path (e.g. the bare `eval_lua_config` seam,
/// which registers no whitelist globals).
///
/// The sink rides mlua app-data (`Lua::set_app_data`, state.rs :2304), which
/// is the supported seam for stashing owned context on a state. The returned
/// `Rc` is the SAME sink the registered closures mutate, so the words are
/// visible after eval returns.
pub fn whitelist_sink(lua: &Lua) -> Option<Rc<RefCell<WhitelistSink>>> {
    lua.app_data_ref::<Rc<RefCell<WhitelistSink>>>()
        .map(|r| Rc::clone(&r))
}

/// Register the Lua `whitelist_append` global (unit E1b, 2026-12-27).
///
/// Ground semantics (bootstrap.lua :34-:46):
///  1. Iterate `list:gmatch("%S+")` — each whitespace-delimited word.
///  2. Filter: `type(w) == 'string'` (always true for gmatch without captures,
///     but ground checks it explicitly — bootstrap.lua :36).
///  3. Filter: `w:match('^%a') ~= nil` — word starts with a letter
///     (bootstrap.lua :37, LuaJIT lib_string.c str_find_aux :464-:478).
///  4. Branch: `is_prefix` → `ffi.C.snort_whitelist_add_prefix(w)`
///     (module_manager.cc :652-:655), else `ffi.C.snort_whitelist_append(w)`
///     (module_manager.cc :647-:650).
///
/// The closure takes `mlua::Value` (NOT `String`) so a missing/nil arg
/// arrives as `Value::Nil` BEFORE the body (mlua FromLuaMulti blanket,
/// multi.rs :66-:80 substitutes Nil for absent slots).
///
/// DOCUMENT-DEFERRED: the ground's ffi.C.* sink rides Shell::allowlist_update
/// (shell.cc :904-:916) which selects between allowlist_prefixes/internal_
/// allowlist/allowlist based on is_prefix + bootstrapped flag (shell.cc :592).
/// The port's sink (WhitelistSink) mirrors the is_prefix branch only; the
/// bootstrapped-flag arm is unobservable here (config-time words always land
/// in the main allowlist per the ground's ctor ordering shell.cc :575-:595).
fn register_whitelist_append_global(
    lua: &Lua,
    sink: Rc<RefCell<WhitelistSink>>,
) -> mlua::Result<()> {
    // Fetch string.gmatch and string.match from the state (LuaJIT builtins,
    // lib_string.c :527-:558 + :464-:478). Function is Clone (function.rs :101)
    // so the handles can be shared across the closure body.
    let string_table: Table = lua.globals().get("string")?;
    let gmatch_fn: Function = string_table.get("gmatch")?;
    let match_fn: Function = string_table.get("match")?;

    let whitelist_fn = lua.create_function(move |_, (list, is_prefix): (Value, Option<bool>)| -> mlua::Result<()> {
        // (1) bootstrap.lua :34 — nil check: ground does NOT explicitly check
        // nil, but `list:gmatch(...)` would raise on a nil list. The port
        // mirrors that by letting the gmatch call raise naturally.
        let list_str = match list {
            Value::String(s) => s.to_string_lossy(),
            Value::Nil => return Err(mlua::Error::runtime("attempt to index a nil value")),
            other => other.to_string()?,
        };

        // (2) bootstrap.lua :35 — iterate list:gmatch("%S+"). The gmatch
        // iterator is a stateless C closure (LuaJIT lib_string.c :527-:550)
        // holding position in upvalue 3; calling it with no args advances
        // the iteration. mlua's FromLuaMulti blanket (multi.rs :66-:80)
        // decodes a 0-return (nil) as Value::Nil, terminating the loop.
        let iter = gmatch_fn.call::<Function>((list_str.clone(), "%S+"))?;

        loop {
            let word_val = iter.call::<Value>(())?;
            let word = match word_val {
                Value::Nil => break,
                Value::String(s) => s.to_string_lossy(),
                // bootstrap.lua :36 `type(w) == 'string'` — gmatch without
                // captures always yields strings, but ground checks it.
                other => other.to_string()?,
            };

            // (3) bootstrap.lua :36 — type check (always true for gmatch
            // without captures, but ground's explicit check is mirrored).
            // (4) bootstrap.lua :37 — w:match('^%a') ~= nil: word starts
            // with a letter. LuaJIT str_find_aux (lib_string.c :464-:478)
            // with find=0 (string.match) pushes the whole match or nil.
            let starts_letter = match_fn
                .call::<Option<String>>((word.clone(), "^%a"))?
                .is_some();

            if starts_letter && !word.is_empty() {
                // (5) bootstrap.lua :38-:42 — is_prefix branch.
                let mut sink_ref = sink.borrow_mut();
                sink_ref.append(&word, is_prefix.unwrap_or(false));
            }
        }

        Ok(())
    })?;

    lua.globals().set("whitelist_append", whitelist_fn)?;
    Ok(())
}

/// Register the Lua `snort_whitelist_append` global (unit E1b, 2026-12-27).
///
/// Ground semantics (bootstrap.lua :48-:50): `snort_whitelist_append(list)`
/// = `whitelist_append(list, false)`. The closure delegates to the registered
/// `whitelist_append` global with is_prefix=false.
fn register_snort_whitelist_append_global(lua: &Lua) -> mlua::Result<()> {
    let whitelist_fn = lua.globals().get::<Function>("whitelist_append")?;
    let snort_fn = lua.create_function(move |_, list: Value| -> mlua::Result<()> {
        // bootstrap.lua :49 — whitelist_append(list, false)
        whitelist_fn.call::<()>((list, false))?;
        Ok(())
    })?;
    lua.globals().set("snort_whitelist_append", snort_fn)?;
    Ok(())
}

/// Register the Lua `snort_whitelist_add_prefix` global (unit E1b, 2026-12-27).
///
/// Ground semantics (bootstrap.lua :52-:54): `snort_whitelist_add_prefix(list)`
/// = `whitelist_append(list, true)`. The closure delegates with is_prefix=true.
fn register_snort_whitelist_add_prefix_global(lua: &Lua) -> mlua::Result<()> {
    let whitelist_fn = lua.globals().get::<Function>("whitelist_append")?;
    let prefix_fn = lua.create_function(move |_, list: Value| -> mlua::Result<()> {
        // bootstrap.lua :53 — whitelist_append(list, true)
        whitelist_fn.call::<()>((list, true))?;
        Ok(())
    })?;
    lua.globals().set("snort_whitelist_add_prefix", prefix_fn)?;
    Ok(())
}

/// Register the Lua `get_module_version` global (unit E1b, 2026-12-27).
///
/// Ground semantics (bootstrap.lua :67-:69): `get_module_version(name, type)`
/// → `ffi.C.get_module_version(name, type)` (module_manager.cc :683-:699):
///  - null name → -1
///  - no module + no type → -1
///  - no module + type → 0 if api exists, else -1
///  - module exists → api ? api->version : 0
///
/// The port already has the backing implementation at module_manager.rs :274
/// (raw C-string interface). This closure bridges Lua args to the Rust fn.
/// Stock configs do NOT call this global, but it is defined in bootstrap.lua
/// and exported to the sandbox (bootstrap.lua :146-:169), so it is registered
/// here for ground-faithfulness.
fn register_get_module_version_global(lua: &Lua) -> mlua::Result<()> {
    let get_ver_fn = lua.create_function(|_, (name, type_): (Option<String>, Option<String>)| -> mlua::Result<i32> {
        // Convert to raw C strings (ground ffi.C.get_module_version interface).
        let name_c = match name {
            Some(ref s) => CString::new(s.as_str()).map_err(|e| mlua::Error::runtime(e.to_string()))?,
            None => return Ok(-1), // ground module_manager.cc :690-:693 null name → -1
        };
        let type_c = type_.and_then(|s| CString::new(s).ok());
        
        let result = ModuleManager::get_module_version(
            name_c.as_ptr(),
            type_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        );
        Ok(result)
    })?;
    lua.globals().set("get_module_version", get_ver_fn)?;
    Ok(())
}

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

/// The owned resolution context for the `include` closure (unit E1).
///
/// Ground's `include` is a Lua-level function (bootstrap.lua :96-:139) that
/// calls `ffi.C.push_include_path(file)` (module_manager.cc :657-:664) to
/// resolve the path through the get_config_file ladder and push a
/// parse-location, then `dofile(fname)` (bootstrap.lua :126), then
/// `pop_include_path()` (module_manager.cc :666-:669). The port's closure
/// reuses the SAME ladder (`ParseConf::get_config_file`, parse_conf.rs
/// :294-:324) and the state's own `dofile` (LuaJIT lib_base.c :452-:461).
///
/// The context is owned (Rc + RefCell) because mlua's `create_function`
/// requires `Fn + 'static` (state.rs :1583-:1588); the `send` feature is
/// OFF so `MaybeSend` is trivial (types.rs :224-:226) and `Rc` is allowed.
/// The RefCell borrows are ALWAYS dropped before the `dofile` call so
/// nested includes (which re-enter the closure) can borrow again.
struct IncludeCtx {
    /// The parse-location stack (ground parse_conf.cc file-statics `files`).
    /// Shared with the top-level push so nested includes resolve against
    /// the INCLUDING file's directory (the "F" rung, parse_conf.cc :138-:148).
    pc: RefCell<ParseConf>,
    /// The minimal SnortConfig the ladder reads (`include_path` for the "I"
    /// rung, parse_conf.cc :156-:162; `show_file_codes` for the Loading log).
    sc: ParseConfSnortConfig,
    /// The conf-files seat (`snort_conf` / `snort_conf_dir` for the "F"/"C"
    /// rungs, parse_conf.cc :138-:154).
    cf: ConfFiles,
    /// The ctx's OWN LogEngine for the Loading/Finished parse-location logs
    /// (parse_conf.cc :104-:122). DOCUMENT-DEFERRED: these ride the ctx's
    /// local log, not the world transcript (see the module doc block).
    log: LogEngine,
}

/// Register the Lua `include` global (unit E1, 2026-12-26).
///
/// Ground semantics (bootstrap.lua :96-:139), in order:
///  1. nil-check -> `error("include nil file", 2)` (bootstrap.lua :98).
///  2. `ffi.C.push_include_path(file)` (bootstrap.lua :101) resolves the
///     path through the get_config_file ladder seeded `path=""`
///     (module_manager.cc :657-:664) and pushes a parse-location
///     (module_manager.cc :662, line defaults to 1 per parser.h :45).
///  3. `dofile(fname)` (bootstrap.lua :126, the NON-sandbox arm) executes
///     the resolved file in the SAME Lua state (LuaJIT luaL_loadfile +
///     lua_call, lib_base.c :452-:461). Errors propagate (ground does NOT
///     pcall the included file — the raise rides up to the top-level
///     load_config pcall, sh-ell.cc :552-:556).
///  4. `pop_include_path()` (bootstrap.lua :138, module_manager.cc
///     :666-:669) pops the parse-location.
///
/// The closure takes `mlua::Value` (NOT `String`) so a missing/nil arg
/// arrives as `Value::Nil` BEFORE the body (mlua's FromLuaMulti blanket,
/// multi.rs :66-:70, would otherwise raise a type error before the
/// ground-shaped `include nil file` check can run).
///
/// DOCUMENT-DEFERRED (full cites in the module doc block above): the
/// `_snort_path` stack (bootstrap.lua :75-:94), the
/// `ips.includer`/`file_inspect.includer` bookkeeping (bootstrap.lua
/// :129-:135), and the sandbox branch (bootstrap.lua :105-:124).
fn register_include_global(lua: &Lua, ctx: Rc<RefCell<IncludeCtx>>) -> mlua::Result<()> {
    let include_fn = lua.create_function(move |lua, file: mlua::Value| -> mlua::Result<()> {
        // (1) bootstrap.lua :98 — the nil check (ground raises level 2).
        if matches!(file, mlua::Value::Nil) {
            return Err(mlua::Error::runtime("include nil file"));
        }
        let file_str = match file {
            mlua::Value::String(s) => s.to_string_lossy(),
            other => other.to_string()?,
        };

        // (2) module_manager.cc :657-:664 — resolve through the ladder and
        // push the parse-location. The borrow is scoped so it is DROPPED
        // before the dofile call (nested includes re-enter this closure).
        let resolved_path = {
            let mut ctx_ref = ctx.borrow_mut();
            // Destructure once so pc/sc/cf/log are disjoint references (the
            // chained `ctx_ref.pc.borrow_mut().m(&ctx_ref.sc, &mut ctx_ref.log)`
            // form holds the RefMut guard across a sibling field borrow).
            let IncludeCtx { pc, sc, cf, log } = &mut *ctx_ref;
            // module_manager.cc :660 — the ladder is seeded with an EMPTY
            // path (the ground's `static std::string path; path = "";`), so
            // the "F" rung seeds from get_parse_file() (the stack top = the
            // INCLUDING file's path), which is what makes a relative include
            // resolve against the including file's directory.
            let mut buf: Vec<u8> = Vec::new();
            let code = pc.borrow().get_config_file(&file_str, &mut buf, sc, cf);
            // Ground returns `path.c_str()` EVEN when code is nullptr
            // (module_manager.cc :663) — on a ladder miss `buf` holds the
            // last "W" attempt ("./"+arg, parse_conf.cc :164-:168), and
            // dofile on that produces the ground-shaped "cannot open" error.
            let resolved = String::from_utf8_lossy(&buf).into_owned();
            // module_manager.cc :662 — push_parse_location(code, path, file)
            // with line defaulting to 1 (parser.h :45).
            pc.borrow_mut().push_parse_location(
                code,
                Some(&resolved),
                Some(&file_str),
                1,
                sc,
                log,
            );
            resolved
        };

        // (3) bootstrap.lua :126 — dofile(fname). LuaJIT's dofile is
        // luaL_loadfile + lua_call (lib_base.c :452-:461); it raises on a
        // missing file ("cannot open %s: %s", lj_load.c :110) or a syntax
        // error, and the raise propagates (ground does not pcall).
        let dofile: mlua::Function = lua.globals().get("dofile")?;
        let result = dofile.call::<()>(resolved_path);

        // (4) module_manager.cc :666-:669 — pop the parse-location. (Ground
        // does NOT pop when dofile raises — the error longjmps past — but
        // the ParseConf is per-eval here, so popping keeps the stack clean
        // with no observable difference.)
        {
            let mut ctx_ref = ctx.borrow_mut();
            let IncludeCtx { pc, sc, log, .. } = &mut *ctx_ref;
            pc.borrow_mut().pop_parse_location(sc, log);
        }

        result
    })?;
    lua.globals().set("include", include_fn)?;
    Ok(())
}

/// Evaluate a Lua config file with the `include` global registered and the
/// ground's path-resolution context (unit E1, 2026-12-26).
///
/// This is the ground `Shell::configure` essence for the config-file leg
/// (sh-ell.cc :620-:711):
///  * resolve the top-level file through the ladder and push its
///    parse-location with line=0 (sh-ell.cc :653-:670 — the explicit 0
///    overrides parser.h :45's default 1: "use line = 0 for lua to suppress
///    line numbers for errors or warnings"), so a relative `include` in the
///    top-level file resolves against the `-c` file's directory (the "F"
///    rung, parse_conf.cc :138-:148, seeds from get_parse_file());
///  * register `include` (bootstrap.lua :96-:139) — see
///    `register_include_global`;
///  * load + eval the file (the existing `eval_lua_config` legs: 0x1B
///    bytecode reject sh-ell.cc :530-:538, luaL_loadfile arm :540-:544,
///    lua_pcall arm :552-:556);
///  * pop the top-level parse-location (sh-ell.cc :711).
///
/// `include_path` seeds the "I" rung (parse_conf.cc :156-:162); `conf_files`
/// seeds the "F"/"C" rungs; `log` receives the Loading/Finished
/// parse-location lines (ground print_parse_file, parse_conf.cc :94-:122).
pub fn eval_lua_config_with_context(
    path: &str,
    conf_files: &ConfFiles,
    include_path: &str,
    log: &mut LogEngine,
) -> Result<Lua, LuaConfigError> {
    let mut pconf = ParseConf::new();
    let mut pc_sc = ParseConfSnortConfig::default();
    pc_sc.include_path = include_path.to_string();

    // sh-ell.cc :653-:670 — resolve the top-level file through the ladder
    // (seeded with the file itself, mirroring `path = parse_from`) and push
    // its parse-location with line=0. On a ladder miss the ground reports
    // "can't find %s" (sh-ell.cc :666); the port keeps the existing
    // read/load arms below for that case (pinned by the twin tests), so a
    // miss here only means the parse-location is pushed with the raw path.
    let mut resolved: Vec<u8> = path.as_bytes().to_vec();
    let code = pconf.get_config_file(path, &mut resolved, &pc_sc, conf_files);
    let top_path = String::from_utf8_lossy(&resolved).into_owned();
    pconf.push_parse_location(code, Some(&top_path), Some(path), 0, &pc_sc, log);

    // The include closure context. The top-level location is ALREADY on
    // pconf's stack, so a nested include resolves against `path`'s directory.
    let ctx = Rc::new(RefCell::new(IncludeCtx {
        pc: RefCell::new(pconf),
        sc: pc_sc,
        cf: conf_files.clone(),
        log: LogEngine::default(),
    }));

    let lua = Lua::new();
    if let Err(e) = register_include_global(&lua, Rc::clone(&ctx)) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }

    // Unit E1b (2026-12-27): register the whitelist family so stock configs
    // calling snort_whitelist_append(default_whitelist) at snort_defaults.lua
    // :1496 do not crash with "attempt to call global 'snort_whitelist_append'
    // (a nil value)". The sink is seam-local (DOCUMENT-DEFERRED from the
    // ground's Shell::allowlist_update at shell.cc :904-:916 — no ShellWorld
    // handle reaches this eval seam). Ground semantics: bootstrap.lua :34-:54.
    let whitelist_sink = Rc::new(RefCell::new(WhitelistSink::default()));
    // Store the SAME sink on the state (mlua app-data, state.rs :2304) so the
    // public `whitelist_sink(lua)` read face can consult the collected words
    // after eval returns (twin-test face). The closures hold a clone of this
    // same Rc, so app-data and the closures mutate ONE sink.
    lua.set_app_data(Rc::clone(&whitelist_sink));
    if let Err(e) = register_whitelist_append_global(&lua, Rc::clone(&whitelist_sink)) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }
    if let Err(e) = register_snort_whitelist_append_global(&lua) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }
    if let Err(e) = register_snort_whitelist_add_prefix_global(&lua) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }
    // get_module_version: bootstrap.lua :67-:69 → module_manager.cc :683-:699.
    // Stock configs do not call it, but it is defined in bootstrap.lua and
    // exported to the sandbox (:146-:169), so registered for ground-faithfulness.
    if let Err(e) = register_get_module_version_global(&lua) {
        return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
    }

    // The existing eval legs (identical to eval_lua_config): read, 0x1B
    // bytecode reject, luaL_loadfile (into_function), lua_pcall (call).
    let eval_result = (|| -> Result<(), LuaConfigError> {
        let src = match std::fs::read(path) {
            Ok(src) => src,
            Err(e) => return Err(LuaConfigError::Load(path.to_string(), e.to_string())),
        };
        if src.first() == Some(&LUA_BYTECODE_ESCAPE) {
            return Err(LuaConfigError::Bytecode(path.to_string()));
        }
        let chunk = lua.load(&src).set_name(path.to_string());
        let func = match chunk.into_function() {
            Ok(f) => f,
            Err(e) => return Err(LuaConfigError::Load(path.to_string(), e.to_string())),
        };
        if let Err(e) = func.call::<()>(()) {
            return Err(LuaConfigError::Init(path.to_string(), e.to_string()));
        }
        Ok(())
    })();

    // sh-ell.cc :711 — pop the top-level parse-location. The ParseConf lives
    // in ctx; the pop logs through the caller's log (the same log the push
    // used). The closure is not running here, so the RefCell borrow is free.
    {
        let mut ctx_ref = ctx.borrow_mut();
        let IncludeCtx { pc, sc, log, .. } = &mut *ctx_ref;
        pc.borrow_mut().pop_parse_location(sc, &mut *log);
    }

    eval_result.map(|()| lua)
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