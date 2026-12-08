//! `profiler/profiler_module.h` (43 L, md5 `ef5ba49f09472b09e30061aeef1e4fa7` @ `fe29cbe7403a`)
//! rides the profiler module: the C `ProfilerModule` class that inherits from
//! `snort::Module` and overrides the module interface methods.
//!
//! The C `ProfilerModule` class (h:25-38) inherits from `snort::Module` (h:25)
//! and overrides the module interface methods: `set` (h:29), `end` (h:30),
//! `get_profile` (h:32), `get_commands` (h:33), and `get_usage` (h:35-36).
//! The C `snort::Value` and `snort::SnortConfig` types are unlanded, so the
//! Rust face folds those slots as raw-pointer presence slots (the API-record/
//! fold law). The C class is not landed (the Rust face rides a no-op stub).

/// The C `ProfilerModule` class (h:25-38).
///
/// The C class inherits from `snort::Module` and overrides the module
/// interface methods. The Rust face rides a no-op stub (the C implementation
/// is not landed).
pub struct ProfilerModule;

impl ProfilerModule {
    /// The C ctor (h:27): `ProfilerModule()`.
    /// The Rust face rides a `new` that constructs the ProfilerModule.
    pub fn new() -> Self {
        Self
    }

    /// The C `set` method (h:29): `bool set(const char*, snort::Value&, snort::SnortConfig*) override`.
    /// The Rust face rides a `set` that is a no-op (the C implementation is not landed).
    /// `value` rides the C `snort::Value&` as a raw-pointer presence slot (the C type is unlanded).
    /// `config` rides the C `snort::SnortConfig*` as a raw-pointer presence slot (the C type is unlanded).
    pub fn set(&mut self, _name: &str, _value: *mut std::ffi::c_void, _config: *mut std::ffi::c_void) -> bool {
        // The C `set(name, value, config)` rides as a no-op (the Rust
        // posture — the C implementation is not landed).
        false
    }

    /// The C `end` method (h:30): `bool end(const char*, int, snort::SnortConfig*) override`.
    /// The Rust face rides an `end` that is a no-op (the C implementation is not landed).
    /// `config` rides the C `snort::SnortConfig*` as a raw-pointer presence slot (the C type is unlanded).
    pub fn end(&mut self, _name: &str, _flags: i32, _config: *mut std::ffi::c_void) -> bool {
        // The C `end(name, flags, config)` rides as a no-op (the Rust
        // posture — the C implementation is not landed).
        false
    }

    /// The C `get_profile` method (h:32): `snort::ProfileStats* get_profile(unsigned, const char*&, const char*&) const override`.
    /// The Rust face rides a `get_profile` that is a no-op (the C implementation is not landed).
    pub fn get_profile(&self, _index: u32, _name: &mut &str, _description: &mut &str) -> Option<*mut std::ffi::c_void> {
        // The C `get_profile(index, name, description)` rides as a no-op (the Rust
        // posture — the C implementation is not landed).
        None
    }

    /// The C `get_commands` method (h:33): `const snort::Command* get_commands() const override`.
    /// The Rust face rides a `get_commands` that is a no-op (the C implementation is not landed).
    pub fn get_commands(&self) -> Option<*mut std::ffi::c_void> {
        // The C `get_commands()` rides as a no-op (the Rust
        // posture — the C implementation is not landed).
        None
    }

    /// The C `get_usage` method (h:35-36): `Usage get_usage() const override { return GLOBAL; }`.
    /// The Rust face rides a `get_usage` that returns `Usage::GLOBAL` (the C implementation is not landed).
    pub fn get_usage(&self) -> Usage {
        // The C `get_usage()` returns `GLOBAL` (h:36).
        Usage::GLOBAL
    }
}

impl Default for ProfilerModule {
    fn default() -> Self {
        Self::new()
    }
}

/// The C `Usage` enum (not defined in this header, but referenced by `get_usage`).
/// The Rust face rides a marker enum (the C enum is not landed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    /// The C `GLOBAL` usage (h:36).
    GLOBAL,
}