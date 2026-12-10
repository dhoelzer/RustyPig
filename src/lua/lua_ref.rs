//! `lua/lua_ref.h` (33 L, md5 `7cc60e8b96f81737a03d5009ad74af35`).
//!
//! Lua reference.
//! Ground: `/opt/data/snort3-src/src/lua/lua_ref.h`.
//!
//! Deviations:
//! - The C `LuaRef` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `LuaRef` (lua_ref.h:25-29).
/// Lua reference.
pub struct LuaRef {
    // Stub: C integration point.
}
