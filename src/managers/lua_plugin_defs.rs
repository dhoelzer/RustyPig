// lua_plugin_defs helpers - ported from managers/lua_plugin_defs.h
use std::os::raw::c_void;

pub struct LuaPluginDefs {
    // Stub: C integration point.
}

impl LuaPluginDefs {
    pub fn new() -> Self {
        Self {}
    }
}
