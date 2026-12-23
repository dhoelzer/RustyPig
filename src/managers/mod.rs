pub mod action_manager;
pub mod codec_manager;
pub mod connector_manager;
pub mod event_manager;
pub mod inspector_manager;
pub mod ips_manager;
pub mod lua_plugin_defs;
pub mod lua_config; // 2026-12-23 — the snort.lua load+eval leg (Shell::load_config essence)
pub mod mp_transport_manager;
pub mod mpse_manager;
pub mod plug_interface;
pub mod plugin;
pub mod plugin_manager;
pub mod policy_selector_manager;
pub mod script_manager;
pub mod so_manager;
pub mod trace_logger_manager;

pub mod module_manager; // row 1056 — managers/module_manager.h (106 L)
