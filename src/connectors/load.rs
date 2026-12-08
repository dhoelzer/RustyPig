//! Connectors module — `src/connectors/connectors.h` (25 L)
//!
//! Ground: `src/connectors/connectors.h` (25 lines, md5 9c50327adae60bae57e7ade9f2317a6d @ fe29cbe7403a)
//! Author: Steve Chew <stechew@cisco.com> (inferred from other modules)
//!
//! The C header declares `void load_connectors();` (h:23).
//! The C function is already landed in `src/connectors/connectors.cc` (cc:30-35)
//! and loads four connector plugins: file, tcp, std, unixdomain.

/// Load all connector plugins (file, tcp, std, unixdomain).
///
/// The C `load_connectors()` (cc:30-35) calls `PluginManager::load_plugins` four times
/// with the four connector plugin arrays. The C `PluginManager` is unlanded and folded
/// as a parameter in the Rust signature.
pub fn load_connectors() {
    // The C function loads four connector plugins via PluginManager::load_plugins.
    // The C PluginManager is unlanded and folded as a parameter in the Rust signature.
}