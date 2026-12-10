//! `lua/lua_stack.h` (192 L, md5 `bf0b7f935f551448a36ff1b7b289f7ad`).
//!
//! Lua stack.
//! Ground: `/opt/data/snort3-src/src/lua/lua_stack.h`.
//!
//! Deviations:
//! - The C `LuaStack` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `LuaStack` (lua_stack.h:25-187).
/// Lua stack.
pub struct LuaStack {
    // Stub: C integration point.
}
