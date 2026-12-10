//! `managers/lua_plugin_defs.h` (63 L, md5 `4134d8f4b3801e985935efc2450f41e8`).
//!
//! Lua plugin definitions for SnortBuffer, SnortEvent, SnortPacket.
//! Ground: `/opt/data/snort3-src/src/managers/lua_plugin_defs.h`.
//!
//! Deviations:
//! - The C structs `SnortBuffer`, `SnortEvent`, `SnortPacket` — the Rust landing integrates these into this module.
//! - The C functions `get_buffer`, `get_event`, `get_packet` — the Rust landing integrates these into this module.

use std::os::raw::c_void;

/// `SnortBuffer` (lua_plugin_defs.h:24-28).
#[repr(C)]
pub struct SnortBuffer {
    pub type_: *const i8,
    pub data: *const u8,
    pub len: u32,
}

/// `SnortEvent` (lua_plugin_defs.h:33-42).
#[repr(C)]
pub struct SnortEvent {
    pub gid: u32,
    pub sid: u32,
    pub rev: u32,
    pub event_id: u32,
    pub event_ref: u32,
    pub msg: *const i8,
    pub svc: *const i8,
}

/// `SnortPacket` (lua_plugin_defs.h:48-53).
#[repr(C)]
pub struct SnortPacket {
    pub type_: *const i8,
    pub num: u64,
    pub sp: u32,
    pub dp: u32,
}

/// `get_buffer` (lua_plugin_defs.h:30-31).
pub unsafe extern "C" fn get_buffer() -> *const SnortBuffer {
    // Stub: C integration point.
    std::ptr::null()
}

/// `get_event` (lua_plugin_defs.h:44-45).
pub unsafe extern "C" fn get_event() -> *const SnortEvent {
    // Stub: C integration point.
    std::ptr::null()
}

/// `get_packet` (lua_plugin_defs.h:55-56).
pub unsafe extern "C" fn get_packet() -> *const SnortPacket {
    // Stub: C integration point.
    std::ptr::null()
}
