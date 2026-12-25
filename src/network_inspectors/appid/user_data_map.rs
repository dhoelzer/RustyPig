//! Port of snort3 src/network_inspectors/appid/user_data_map.h (+ .cc):
//! the Lua-detector user-data map. Ground: user_data_map.h 54 L,
//! user_data_map.cc 95 L.
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `UserDataMaps` typedef (h:36-37, `unordered_map<string,
//!   unordered_map<string, string>>`) folds to a nested `HashMap`
//!   seat (iteration order is not observable through the ground API).
//! * `class UserDataMap` (h:38-54, cc:27-95) folds to a Rust struct
//!   with `add_user_data`, `get_user_data_value_str` and
//!   `set_configuration_completed`.
//! * Ground `THREAD_LOCAL bool configuration_completed` (cc:29) folds
//!   to a `Cell<bool>` carried on the struct (the port models
//!   thread-locals explicitly per the thread.rs precedent).
//! * Ground `snort::get_thread_type()` (cc:40) folds to a
//!   `&ThreadState` parameter — the port has no global thread registry,
//!   so the caller passes the seat (house pattern, cf. thread.rs).
//! * `APPID_LOG` warning legs (cc:43, cc:58) DOCUMENTED-DEFERRED —
//!   the logging macro is unported; the return-value semantics are
//!   preserved exactly.

use std::collections::HashMap;
use std::cell::Cell;

use crate::main::thread::{SThreadType, ThreadState};

/// Port of the ground `class UserDataMap` (h:38-54, cc:27-95).
#[derive(Debug, Clone, Default)]
pub struct UserDataMap {
    /// Ground cc:30 (via h:52) `UserDataMaps user_data_maps` —
    /// `unordered_map<string, unordered_map<string, string>>`.
    user_data_maps: HashMap<String, HashMap<String, String>>,
    /// Ground cc:29 `static THREAD_LOCAL bool configuration_completed`.
    configuration_completed: Cell<bool>,
}

impl UserDataMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground `bool add_user_data(const std::string& table, const
    /// std::string& key, const std::string& item, bool
    /// override_existing = false)` (h:42-43, cc:36-74).
    ///
    /// Ground cc:40-46: non-main-thread callers are rejected (the
    /// APPID_LOG warning leg is DOCUMENTED-DEFERRED); the port takes
    /// the thread seat as a `&ThreadState` parameter because the port
    /// has no global thread registry.
    ///
    /// Ground cc:48-72: existing table + override_existing -> assign;
    /// existing table without override -> try_emplace, duplicate key
    /// rejected (APPID_LOG leg DOCUMENTED-DEFERRED); missing table ->
    /// create the table with one entry. Returns true on insert/assign.
    pub fn add_user_data(
        &mut self,
        ts: &ThreadState,
        table: &str,
        key: &str,
        item: &str,
        override_existing: bool,
    ) -> bool {
        // Ground cc:40-46: non-main thread -> false.
        if ts.get_thread_type() != SThreadType::Main {
            // cc:42-44: configuration_completed warning leg —
            // APPID_LOG DOCUMENTED-DEFERRED.
            return false;
        }

        match self.user_data_maps.get_mut(table) {
            Some(user_map) => {
                if override_existing {
                    // Ground cc:51-53: table_it->second[key] = item.
                    user_map.insert(key.to_string(), item.to_string());
                    true
                } else {
                    // Ground cc:57-63: try_emplace; duplicate -> false.
                    if user_map.contains_key(key) {
                        // cc:58-60: duplicate-key APPID_LOG
                        // DOCUMENTED-DEFERRED.
                        false
                    } else {
                        user_map.insert(key.to_string(), item.to_string());
                        true
                    }
                }
            }
            None => {
                // Ground cc:66-71: create the table with one entry.
                let mut user_map = HashMap::new();
                user_map.insert(key.to_string(), item.to_string());
                self.user_data_maps.insert(table.to_string(), user_map);
                true
            }
        }
    }

    /// Ground `const char* get_user_data_value_str(const std::string&
    /// table, const std::string& key)` (h:44, cc:76-89): returns the
    /// stored value, or None when table/key absent. Ground returns a
    /// `const char*` (nullptr when absent); the Rust seat returns
    /// `Option<&str>` borrowed from the map (the map outlives the
    /// borrow through `&self`).
    pub fn get_user_data_value_str(&self, table: &str, key: &str) -> Option<&str> {
        self.user_data_maps
            .get(table)
            .and_then(|user_map| user_map.get(key))
            .map(|s| s.as_str())
    }

    /// Ground `static void set_configuration_completed(bool completed)`
    /// (h:46, cc:92-95).
    pub fn set_configuration_completed(&self, completed: bool) {
        self.configuration_completed.set(completed);
    }
}
