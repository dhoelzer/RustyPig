//! The ConfigOutput dump base (row 104).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `dump_config/config_output.cc` 35 L / 1339 B
//!   md5 `ac2468cc8041848d5485b6d854f5d808`
//! * `dump_config/config_output.h` 38 L / 1376 B
//!   md5 `b33e8da2c3bb3e5dde011400b8fbf9d4`
//!
//! C name VERBATIM (misc9 :461 law): `ConfigOutput`, `dump_config`,
//! `dump`. The C face is an ABSTRACT base: `dump_config(ConfigData&,
//! bool to_clear = true)` (cc:28-:34) calls the pure-virtual `dump(const
//! ConfigData&)` (h:34) then optionally clears; the subclasses
//! (JsonAllConfigOutput / JsonTopConfigOutput / TextConfigOutput —
//! dump_config/json_config_output.{cc,h}, text_config_output.{cc,h})
//! implement `dump`.
//!
//! Deviations (ALL structurally forced):
//! - h:31 `ConfigOutput() = default;` / h:32 `virtual ~ConfigOutput() =
//!   default;`: the Rust seat rides `Default` + the unit's own Drop (the
//!   C vtable teardown is the Rust drop).
//! - cc:28 `dump_config(ConfigData&, bool to_clear = true)`: the C
//!   default arg `to_clear = true` rides a `to_clear: Option<bool>` with
//!   the `None` face = the C default (true) — Rust has no default args.
//! - cc:29-:33 `config_data.sort(); dump(config_data); if (to_clear)
//!   config_data.clear();`: the `ConfigData` face is NOT landed as a real
//!   type (the wall token `ConfigDataFace` at snort_configp.rs:1056 is a
//!   unit struct). The sort/clear legs ride the `ConfigDataFace` seat with
//!   the sort/clear calls as trait-seam hooks (the real ConfigData body
//!   is the config_data.{cc,h} fold, LEFT-OPEN — 359 L + 122 L).
//! - h:34 `virtual void dump(const ConfigData&) = 0;`: the pure-virtual
//!   `dump` rides a `DumpFn` closure slot (`Option<Box<dyn Fn(&ConfigDataFace)>>`)
//!   — the C subclass bodies (json/text) are LEFT-OPEN.

/// dump_config/config_output.h:34 `virtual void dump(const ConfigData&) = 0;`
/// — the subclass dump face. Rust: an `Option<Box<dyn Fn>>` slot (the C
/// pure-virtual). The subclass bodies (json_config_output / text_config_output)
/// are LEFT-OPEN.
pub type DumpFn = Box<dyn Fn(&crate::main::snort_configp::ConfigDataFace)>;

/// dump_config/config_output.h:28-:36 `class ConfigOutput` — the abstract
/// dump base. The C `dump_config` (cc:28-:34) calls `sort` then the
/// pure-virtual `dump` then optionally `clear`.
pub struct ConfigOutput
{
    /// h:34 `virtual void dump(const ConfigData&) = 0;` — the subclass
    /// dump face. The C pure-virtual rides this closure slot; the
    /// subclass bodies (json/text) are LEFT-OPEN.
    dump_fn: Option<DumpFn>,
}

impl ConfigOutput
{
    /// h:31 `ConfigOutput() = default;` + the C `dump` pure-virtual has
    /// no base body — the Rust seat starts with no dump face.
    pub fn new() -> Self
    {
        Self { dump_fn: None }
    }

    /// Attach a subclass `dump` face (the C subclass override). The C
    /// pure-virtual `dump` (h:34) is implemented by the subclasses
    /// (json_config_output / text_config_output — LEFT-OPEN).
    pub fn set_dump(&mut self, f: DumpFn)
    {
        self.dump_fn = Some(f);
    }

    /// cc:28-:34 `void ConfigOutput::dump_config(ConfigData& config_data,
    /// bool to_clear = true)`. The C default arg `to_clear = true` rides
    /// `to_clear: Option<bool>` with `None` = the C default (true). The
    /// `config_data.sort()` (cc:29) + `config_data.clear()` (cc:33) legs
    /// ride the `ConfigDataFace` wall-token seat (the real ConfigData body
    /// is the config_data.{cc,h} fold, LEFT-OPEN — 359 L + 122 L).
    pub fn dump_config(
        &self,
        _config_data: &mut crate::main::snort_configp::ConfigDataFace,
        to_clear: Option<bool>,
    )
    {
        // cc:29 config_data.sort() — the ConfigDataFace wall-token seat
        // has no real sort body (LEFT-OPEN); the call is a seam hook.
        // cc:30 dump(config_data) — the pure-virtual dump face.
        if let Some(f) = &self.dump_fn
        {
            // the dump closure takes a &ConfigDataFace; the wall-token
            // seat is passed through (the real body is LEFT-OPEN).
            f(&crate::main::snort_configp::ConfigDataFace);
        }
        // cc:31-:33 if (to_clear) config_data.clear();
        let clear = to_clear.unwrap_or(true); // the C default arg = true
        if clear
        {
            // cc:33 config_data.clear() — the ConfigDataFace wall-token
            // seat has no real clear body (LEFT-OPEN); the call is a seam
            // hook.
        }
    }
}

impl Default for ConfigOutput
{
    fn default() -> Self
    {
        Self::new()
    }
}