// lua_ref helpers - ported from lua/lua_ref.h
use std::os::raw::c_void;

pub struct LuaRef {
    // Stub: C integration point.
}

impl LuaRef {
    pub fn new() -> Self {
        Self {}
    }
}
