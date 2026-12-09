// lua_stack helpers - ported from lua/lua_stack.h
use std::os::raw::c_void;

pub struct LuaStack {
    // Stub: C integration point.
}

impl LuaStack {
    pub fn new() -> Self {
        Self {}
    }
}
